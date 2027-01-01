/*
 * Copyright 2001-2026 Todd Richmond
 *
 * This file is part of Blister - a light weight, scalable, high performance
 * C++ server framework.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may not use this file except in compliance with the License. You may
 * obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ClientPool_h
#define ClientPool_h

#include <memory>
#include <ranges>
#include <vector>
#include "Config.h"
#include "HTTPClient.h"
#include "Log.h"
#include "Thread.h"

/*
 * Weighted servers for the client pools: smooth weighted round-robin over
 * servers that are up (all when none are) with exponential backoff after
 * failures. Keys under the refresh() section: servers =
 * host:port|unix:path[*weight],... (a name's addresses split its weight),
 * pathprefix, minconnections, maxconnections, connecttimeout, idletimeout and
 * iotimeout (msec), tls.enable and proxy.url with
 * proxy.user and proxy.pass: clients dial the proxy for TCP servers, which
 * stay the request targets. A bad proxy.url keeps the old proxy. Clients record
 * http::connect(section) and http::<verb>(section) in dtiming
 */
class ClientPool: nocopy {
public:
    virtual ~ClientPool() = default;

    uint numPending(void) const { return pending; }

    // http_client_* series labeled pool, server_address and server_port
    void metrics(PrometheusWriter &w) const {
	const auto [list, pool] = [this] {
	    FastSpinLocker lkr(lck);

	    return pair(srvs, string(tstringtoastring(id)));
	}();
	uint nactive, nidle;
	vector<string> strs;			// address, port per server
	vector<PrometheusLabel> labels;
	vector<PrometheusHTTPStats::Entry> entries;

	connections(nactive, nidle);
	strs.reserve(list.size() * 2);		// labels view these
	labels.reserve(list.size() * 3);
	entries.reserve(list.size());
	for (const auto &s : list) {
	    const size_t start = labels.size();

	    strs.emplace_back(HTTPResponse::metrichost(s->addr));
	    labels.push_back({"pool", pool}); // NOSONAR
	    labels.push_back({"server_address", strs.back()}); // NOSONAR
	    strs.emplace_back(to_string((uint)s->addr.port()));
	    labels.push_back({"server_port", strs.back()}); // NOSONAR
	    entries.emplace_back(s->stats, PrometheusLabels(labels.data() +
		start, 3));
	}
	PrometheusHTTPStats::report(w, "http_client", entries);

	const PrometheusLabel pl[] = {{"pool", pool}};

	w.gauge({"http_client_open_connections",
	    "Open HTTP client connections"}, nactive, {{"pool", pool},
	    {"state", "active"}});
	w.gauge({"http_client_open_connections",
	    "Open HTTP client connections"}, nidle, {{"pool", pool},
	    {"state", "idle"}});
	w.gauge({"http_client_active_requests", "Active HTTP client requests"},
	    pending, pl);
	w.counter({"http_client_retries", "HTTP client request retries"},
	    retries.load(memory_order_relaxed), pl);
    }

    bool refresh(const Config &c, const tchar *section) {
	const tstring list(c.get(T("servers"), T(""), section));
	const tstring path(c.get(T("pathprefix"), T(""), section));
	const tstring purl(c.get(T("proxy.url"), T(""), section));
	bool ok = true;
	shared_ptr<const HTTPProxy> px;

	if (!purl.empty()) {
	    px = HTTPProxy::make(URL(purl.c_str()), c.get(T("proxy.user"), T(""),
		section), c.get(T("proxy.pass"), T(""), section));
	    if (!px) {
		dlogw(Log::mod(T("pool")), Log::cmd(T("proxy")),
		    Log::kv(T("invalid"), purl));
		ok = false;
	    }
	}
	cto = c.get(T("connecttimeout"), ConnectTimeout, section);
	ito = c.get(T("idletimeout"), IdleTimeout, section);
	minconns = c.get(T("minconnections"), MinConnections, section);
	rto = c.get(T("iotimeout"), IOTimeout, section);
	{
	    FastSpinLocker lkr(lck);

	    direct.store(nullptr, memory_order_release);
	    id = section ? section : T("");
	    prefix = path;
	    if (px || purl.empty())
		proxy = std::move(px);
	    tls.reset();
	    if (c.exists(T("tls.enable"), section))
		tls = c.get(T("tls.enable"), false, section);
	    for (const auto &s : srvs)
		retime(*s);
	}
	ok = servers(list) && ok;
	refreshLimit(c, section);
	return ok;
    }
    // add or reactivate the listed servers and drop the rest; false if an
    // entry is invalid, which keeps the unlisted servers
    bool servers(tstring_view list) {
	vector<pair<Sockaddr, double>> found;
	vector<shared_ptr<Server>> old;		// freed after lck is released
	bool ok = true;

	for (const auto r : list | views::split(','))	// resolve before lock
	    ok &= parse(found, tstring_view(r));

	FastSpinLocker lkr(lck);

	if (ok) {
	    for (const auto &s : srvs)
		s->active = false;
	}
	for (const auto &[sa, w] : found) {
	    auto it = ranges::find_if(srvs, [&sa](const auto &s) {
		return s->addr == sa && s->addr.requestedhost() ==
		    sa.requestedhost();
	    });

	    if (it == srvs.end())
		it = srvs.emplace(srvs.end(), newserver(sa));
	    (*it)->active = true;
	    (*it)->weight = w;
	}

	auto [mid, last] = ranges::stable_partition(srvs, [](const auto &s) {
	    return s->active;
	});

	old.assign(make_move_iterator(mid), make_move_iterator(last));
	srvs.erase(mid, last);
	direct.store(srvs.size() == 1 && prefix.empty() ? srvs.front().get() :
	    nullptr, memory_order_release);
	return ok;
    }

protected:
    class Server: nocopy {
    public:
	explicit Server(const Sockaddr &sa): addr(sa) {}
	virtual ~Server() = default;

	bool active = true;
	const Sockaddr addr;
	usec_t backoff = 0, down = 0;
	double cw = 0, weight = 1;	// cw: round-robin current weight
	atomic<uint> errors = 0;
	PrometheusHTTPStats stats;
    };

    static constexpr uint ConnectTimeout = 30 * 1000, IdleTimeout = 30 * 1000,
	IOTimeout = 90 * 1000, MaxTries = 5, MinConnections = 16;

    static const Sockaddr &address(const Server *s) {
	static const Sockaddr none;

	return s ? s->addr : none;
    }
    // request faults that would fail the same on every server
    static bool fatal(int err) {
	return err == EFBIG || err == EINVAL || err == EOVERFLOW;
    }
    static bool retryable(uint sts) {
	return sts == 408 || (sts >= 502 && sts <= 504);
    }

    // caller holds lck
    template<class T> void configure(T &c, Server &s) const {
	c.stats(s.stats);			// s outlives c's requests
	c.timing(id);
	c.proxy(proxyfor(s));
	if constexpr (requires { c.tls(true); }) {
	    if (tls.has_value())
		c.tls(*tls);
	}
    }
    void good(Server &s) {
	if (!s.errors.load(memory_order_relaxed))
	    return;

	FastSpinLocker lkr(lck);

	s.errors = 0;
	s.backoff = s.down = 0;
    }
    void penalize(Server &s) {
	static constexpr usec_t first = 125UL * 1000;
	static constexpr usec_t most = 5UL * 60 * 1000 * 1000;
	const usec_t now = uticks();
	FastSpinLocker lkr(lck);

	if (s.down <= now) {
	    s.errors++;
	    s.backoff = min(max(s.backoff * 2, first), most);
	    s.down = now + s.backoff;
	}
    }
    // caller holds lck; a unix socket server is not proxied
    shared_ptr<const HTTPProxy> proxyfor(const Server &s) const {
	return s.addr.proto() == Sockaddr::UNIX ? nullptr : proxy;
    }
    // caller holds lck; avail is the number of servers considered
    const shared_ptr<Server> *pick(uint &avail) const {
	const shared_ptr<Server> *best = nullptr;
	usec_t now = 0;				// read only if one is down
	double total = 0;

	// A lone server wins even during backoff.
	if (srvs.size() == 1) {
	    avail = 1;
	    return &srvs.front();
	}
	avail = 0;
	for (bool all : { false, true }) {
	    for (const auto &s : srvs) {
		if (!all && s->down && s->down > (now ? now : (now =
		    uticks())))
		    continue;
		avail++;
		total += s->weight;
		s->cw += s->weight;
		if (!best || s->cw > (*best)->cw)
		    best = &s;
	    }
	    if (avail)
		break;
	}
	if (best)
	    (*best)->cw -= total;
	return best;
    }
    // client keys avoid lck
    void retried(const auto &c) {
	retries.fetch_add(1, memory_order_relaxed);
	dtiming.add(c.rkey, 0);
    }
    // caller holds lck; a bare path gets a separator after a prefix
    void settarget(tstring &target, const tchar *path) const {
	target = prefix;
	if (!prefix.empty() && *path != '/')
	    target += (tchar)'/';
	target += path;
    }
    // any server not backing off
    bool up(void) const {
	const usec_t now = uticks();
	FastSpinLocker lkr(lck);

	return ranges::any_of(srvs, [now](const auto &s) {
	    return s->down <= now;
	});
    }

    virtual void connections(uint &nactive, uint &nidle) const = 0;
    virtual Server *newserver(const Sockaddr &sa) const = 0;
    virtual void refreshLimit(const Config &, const tchar *) {}
    // apply new timeouts to existing clients under lck
    virtual void retime(Server &s) { (void)s; }
    static void waited(const HTTPClient &c, timing_t begin) {
	dtiming.record(c.wkey, begin);
    }

    atomic<uint> cto = ConnectTimeout, ito = IdleTimeout,
	minconns = MinConnections, pending = 0;
    atomic<uint64_t> retries = 0;
    atomic<uint> rto = IOTimeout;
    tstring id, prefix;
    mutable SpinLock lck;
    shared_ptr<const HTTPProxy> proxy;
    optional<bool> tls;
    vector<shared_ptr<Server>> srvs;
    atomic<const Server *> direct = nullptr;

private:
    static bool parse(vector<pair<Sockaddr, double>> &out, tstring_view item) {
	static constexpr tchar ws[] = T(" \t");
	tstring host;
	size_t pos;
	ulong port = 0;
	tchar *end = nullptr;
	double weight = 1;

	item.remove_prefix(min(item.find_first_not_of(ws), item.size()));
	item = item.substr(0, item.find_last_not_of(ws) + 1);
	if (item.empty())
	    return true;
	host = item;
	if ((pos = host.find('*')) != host.npos) {
	    weight = tstrtod(host.c_str() + pos + 1, &end);
	    if (*end || host.find_first_not_of(T("0123456789."), pos + 1) !=
		host.npos)	// no inf/nan/exponent: math is finite-only
		weight = 0;
	    host.resize(pos);
	}
	if (host.starts_with(T("unix:"))) {
	    Sockaddr sa;

	    if (weight > 0 && sa.set(host.c_str())) {
		out.emplace_back(sa, weight);
		return true;
	    }
	} else if ((pos = host.rfind(':')) != host.npos && pos + 1 <
	    host.size()) {
	    port = tstrtoul(host.c_str() + pos + 1, &end, 10);
	}
	if (weight <= 0 || !port || port > 65535 || *end) {
	    dlogw(Log::mod(T("pool")), Log::cmd(T("server")),
		Log::kv(T("invalid"), item));
	    return false;
	}
	host.resize(pos);
	if (host.size() > 1 && host.starts_with('[') && host.ends_with(']')) {
	    host.pop_back();
	    host.erase(0, 1);
	}

	const SockaddrList sl(host.c_str(), (ushort)port);

	if (sl.empty()) {
	    dlogw(Log::mod(T("pool")), Log::cmd(T("resolve")),
		Log::kv(T("host"), host));
	    return false;
	}
	pos = out.size();
	for (const auto &sa : sl)
	    out.emplace_back(sa.val, weight);
	for (auto &[addr, w] : out | views::drop(pos))
	    w /= (double)(out.size() - pos);
	return true;
    }
};

/*
 * Blocking HTTP clients (C may be HTTPTLSClient) shared across threads.
 * Request leases a connection until release() or the next request, retrying
 * elsewhere after connect failures, and after socket errors and 408 or
 * 502-504 replies on idempotent methods. Up to minconnections clients idle
 * per server for at most idletimeout (0 never expires). With maxconnections
 * set, requests wait for a leased client, recorded as http::wait(section).
 * The pool must outlive its Requests
 */
template<class C = HTTPClient>
class HTTPClientPool: public ClientPool {
    class Conn: public Server {
    public:
	using Server::Server;

	vector<pair<unique_ptr<C>, usec_t>> idle;	// oldest first
    };

public:
    class Request: ::nocopy {
    public:
	explicit Request(HTTPClientPool &p): pool(p) {}
	~Request() { release(); }

	// server that last handled the request
	const Sockaddr &address(void) const { return pool.address(conn.get()); }
	// response of the last request; nullptr if no server was available
	// or after release()
	C *client(void) const { return cl.get(); }
	int err(void) const { return cl ? cl->err() : ESRCH; }
	uint status(void) const { return cl ? cl->status() : 0; }

	// kept for retries; validated when sent
	template<typename V>
	void header(tstring_view hdr, const V &val) {
	    HTTPResponse::writeheader(hstrm, hdrbad, hdr, val);
	}
	void headers(tstring_view hdrs) { hstrm << hdrs; }

	bool del(const tchar *path) { return send(T("DELETE"), path); }
	bool get(const tchar *path) { return send(T("GET"), path); }
	bool head(const tchar *path) { return send(T("HEAD"), path); }
	bool options(const tchar *path) { return send(T("OPTIONS"), path); }
	bool patch(const tchar *path, const void *data, ulong len) {
	    return send(T("PATCH"), path, data, len);
	}
	bool post(const tchar *path, const void *data, ulong len) {
	    return send(T("POST"), path, data, len);
	}
	bool put(const tchar *path, const void *data, ulong len) {
	    return send(T("PUT"), path, data, len);
	}
	// return the client to the pool once its response is consumed
	void release(void) {
	    if (cl)
		pool.giveback(*conn, std::move(cl));
	}
	bool send(tstring_view op, const tchar *path, const void *data =
	    nullptr, ulong datasz = 0) {
	    const tstring_view hdrs(hstrm.str(), (size_t)hstrm.size());
	    const bool idem = HTTPResponse::classify(op).idem;
	    bool again = false, freeRetry = true, ok = false;

	    pool.pending++;
	    for (uint tries = 0; tries < MaxTries; ) {
		const timing_t begin = Timing::now();
		bool reused, waited;

		if (exchange(again, true))
		    pool.retried(*cl);
		release();
		waited = pool.lease();
		if ((cl = pool.take(conn, target, exchange(path, nullptr))) ==
		    nullptr) {
		    pool.unlease();
		    break;
		}
		if (waited)
		    pool.waited(*cl, begin);
		reused = cl->socket().open();
		if (!reused && !cl->connect(conn->addr, true, pool.cto)) {
		    pool.penalize(*conn);
		    if (!pool.up())	// failed connects retry elsewhere
			break;
		    tries++;
		    continue;
		}
		cl->hdrbad |= hdrbad;
		cl->headers(hdrs);
		ok = cl->send(op, target.c_str(), data, datasz);
		if (ok ? !retryable(cl->status()) : fatal(cl->err())) {
		    if (ok && cl->status() < 500)
			pool.good(*conn);
		    break;
		}
		if (ok ? cl->status() != 408 : !reused)	// idle ones go stale
		    pool.penalize(*conn);
		if (!idem)
		    break;
		if (!(reused && !ok && exchange(freeRetry, false)))
		    tries++;
		if (!ok && reused && cl->socket().open())
		    cl->close();
	    }
	    pool.pending--;
	    hdrbad = false;
	    hstrm.reset();
	    return ok;
	}

    private:
	unique_ptr<C> cl;
	shared_ptr<Server> conn;
	bool hdrbad = false;
	tbufferstream hstrm;
	HTTPClientPool &pool;
	tstring target;
    };

private:
    void connections(uint &nactive, uint &nidle) const override {
	{
	    FastSpinLocker lkr(lck);

	    nidle = 0;
	    for (const auto &s : srvs)
		nidle += (uint)static_cast<const Conn &>(*s).idle.size();
	}
	nactive = busy;
    }
    void giveback(Server &s, unique_ptr<C> c) {
	if (c->keepalive() && c->socket().open()) {
	    const usec_t now = uticks();
	    FastSpinLocker lkr(lck);
	    auto &idle = static_cast<Conn &>(s).idle;

	    if (s.active && idle.size() < minconns)
		idle.emplace_back(std::move(c), now);
	}
	c = nullptr;
	unlease();
    }
    // waits while maxconnections clients are leased; false if unlimited
    bool lease(void) {
	if (!maxconns.load()) {
	    busy++;
	    return false;
	}

	FastLocker lkr(clck);

	while (maxconns && busy >= maxconns)
	    cv.wait();
	busy++;
	return true;
    }
    // path, when set, is prefixed into target
    unique_ptr<C> take(shared_ptr<Server> &sel, tstring &target, const tchar
	*path) {
	shared_ptr<Server> old;
	decltype(Conn::idle) stale;		// closed after lck
	FastSpinLocker lkr(lck);
	uint avail;
	unique_ptr<C> c;
	const shared_ptr<Server> *s;

	if (path)
	    settarget(target, path);
	if ((s = pick(avail)) == nullptr)
	    return nullptr;
	if (sel != *s)		// contended refcounts dominate selection
	    old = exchange(sel, *s);	// freed after lck

	auto &idle = static_cast<Conn &>(**s).idle;

	if (!idle.empty()) {
	    const usec_t life = (usec_t)ito * 1000, now = uticks();
	    const auto it = ranges::find_if(idle.begin() + (ptrdiff_t)(
		idle.size() - min<size_t>(idle.size(), minconns)), idle.end(),
		[life, now](const auto &e) {
		    return !life || e.second + life > now;
		});

	    stale.insert(stale.end(), make_move_iterator(idle.begin()),
		make_move_iterator(it));
	    idle.erase(idle.begin(), it);
	}
	if (!idle.empty()) {
	    c = std::move(idle.back().first);
	    idle.pop_back();
	    c->proxy(proxyfor(**s));		// may differ since leased
	} else {
	    c = make_unique<C>();
	    configure(*c, **s);
	}
	c->timeout(rto, rto);
	return c;
    }
    // decrement before reading maxconns so a waiter that saw a new limit
    // also sees this release
    void unlease(void) {
	busy--;
	if (maxconns.load()) {
	    FastLocker lkr(clck);

	    cv.set();
	}
    }
    Server *newserver(const Sockaddr &sa) const override {
	return new Conn(sa);
    }
    void refreshLimit(const Config &c, const tchar *section) override {
	FastLocker lkr(clck);
	const uint limit = c.get(T("maxconnections"), 0U, section);
	const uint old = maxconns.exchange(limit);

	if (old && (!limit || limit > old))
	    cv.broadcast();
    }

    atomic<uint> busy = 0;		// leased clients
    mutable Lock clck;
    Condvar cv { clck };
    atomic<uint> maxconns = 0;
};

/*
 * Pipelining clients (C may be AsyncHTTPTLSClient) spread over weighted
 * servers, adding connections while all are busy up to minconnections in
 * total. Socket errors and 408 or 502-504 replies retry on other servers if
 * replayable. The pool must outlive its Requests, which must not be destroyed
 * in flight
 */
template<class C = AsyncHTTPClient>
class AsyncHTTPClientPool: public ClientPool {
    class Conn: public Server {
    public:
	using Server::Server;
	~Conn() override {
	    for (C *c : clients)
		c->release();		// deletes itself once idle
	}

	vector<C *> clients;
    };

public:
    class Request: public AsyncHTTPClient::Request {
    public:
	Request(Dispatcher &d, AsyncHTTPClientPool &p):
	    AsyncHTTPClient::Request(d), pool(p) {}
	Request(DispatchObj &parent, AsyncHTTPClientPool &p):
	    AsyncHTTPClient::Request(parent), pool(p) {}

	// server that last handled the request
	const Sockaddr &address(void) const { return pool.address(conn.get()); }

	void del(DispatchCallback cb, const tchar *path) {
	    send(cb, T("DELETE"), path);
	}
	void get(DispatchCallback cb, const tchar *path) {
	    send(cb, T("GET"), path);
	}
	void head(DispatchCallback cb, const tchar *path) {
	    send(cb, T("HEAD"), path);
	}
	void options(DispatchCallback cb, const tchar *path) {
	    send(cb, T("OPTIONS"), path);
	}
	void patch(DispatchCallback cb, const tchar *path, const void *data,
	    ulong len) {
	    send(cb, T("PATCH"), path, data, len);
	}
	void post(DispatchCallback cb, const tchar *path, const void *data,
	    ulong len) {
	    send(cb, T("POST"), path, data, len);
	}
	void put(DispatchCallback cb, const tchar *path, const void *data,
	    ulong len) {
	    send(cb, T("PUT"), path, data, len);
	}
	// resend after a bad response elsewhere; false if out of tries
	bool retry(DispatchCallback cb) {
	    if (ntries >= MaxTries)
		return false;
	    ntries++;
	    ucaller = cb;
	    penalize();
	    start(nullptr, true);
	    return true;
	}
	// data must remain valid until the callback is called
	void send(DispatchCallback cb, tstring_view op, const tchar *path,
	    const void *data = nullptr, ulong len = 0) {
	    ucaller = cb;
	    udata = data;
	    udatasz = len;
	    method = op;
	    hdrs.assign(hstrm.str(), (size_t)hstrm.size());
	    invalidhdrs = exchange(hdrbad, false);
	    hstrm.reset();
	    ntries = 0;
	    set_logprefix(dlog.prefix());
	    start(path);
	}

    private:
	// path, when set, rebuilds target
	bool dispatch(const tchar *path, bool retrying = false) {
	    C *cl = pool.select(conn, hint, target, path);
	    const DispatchCallback cb = ucaller;

	    if (!cl)
		return false;
	    hdrbad |= invalidhdrs;
	    headers(hdrs);
	    // Completion can destroy this request as soon as it is published.
	    if (prepare(cb, *cl, method, target.c_str(), udata, udatasz)) {
		if (retrying)
		    pool.retried(*cl);
		queue();
	    } else {
		cl->release();
		pool.pending--;
		cb.ready();
	    }
	    return true;
	}
	void penalize(void) {
	    if (conn && (sockerr || sts != 408))
		pool.penalize(*conn);
	}
	void start(const tchar *path, bool retrying = false) {
	    pool.pending++;
	    if (!dispatch(path, retrying)) {
		const DispatchCallback cb = ucaller;

		conn.reset();
		reset();
		sockerr = ESRCH;
		pool.pending--;
		cb.ready();
	    }
	}
	// called by the client when done; true if sent again
	bool resend(void) override {
	    if (sockerr) {
		dlogi(logprefix, Log::mod(T("http")), Log::kv(T("server"),
		    conn->addr.ipstr()), Log::error(errstr()));
	    } else {
		dlogl(sts < 300 ? Log::Trace : Log::Info, logprefix,
		    Log::mod(T("http")), Log::kv(T("server"), conn->addr.ipstr()),
		    Log::status(sts));
	    }
	    if (sockerr ? !fatal(sockerr) : retryable(sts)) {
		penalize();
		if (replayable() && ++ntries < MaxTries && (!dialfailed() ||
		    pool.up()) && dispatch(nullptr, true))
		    return true;
	    } else if (!sockerr && sts < 500 && conn) {
		pool.good(*conn);
	    }
	    pool.pending--;
	    return false;
	}

	shared_ptr<Server> conn;
	tstring hdrs, method, target;
	C *hint = nullptr;
	bool invalidhdrs = false;
	uint ntries = 0;
	AsyncHTTPClientPool &pool;
	DispatchCallback ucaller;
	const void *udata = nullptr;
	ulong udatasz = 0;
    };

    explicit AsyncHTTPClientPool(Dispatcher &d): dsp(d) {}

    using ClientPool::refresh;
    bool refresh(const tchar *section) {
	return refresh(dsp.config(), section);
    }

private:
    void connections(uint &nactive, uint &nidle) const override {
	FastSpinLocker lkr(lck);

	nactive = nidle = 0;
	for (const auto &s : srvs) {
	    for (const C *c : static_cast<const Conn &>(*s).clients)
		++(c->numPending() ? nactive : nidle);
	}
    }
    C *select(shared_ptr<Server> &sel, C *&hint, tstring &target,
	const tchar *path) {
	// sel keeps hint alive even if a refresh drops the server.
	if (path && sel && direct.load(memory_order_acquire) == sel.get() &&
	    !hint->reserveIdle()) {
	    target = path;
	    return hint;
	}

	shared_ptr<Server> old;
	FastSpinLocker lkr(lck);
	uint avail, least = UINT_MAX;
	C *best = nullptr;
	const shared_ptr<Server> *s;

	if (path)
	    settarget(target, path);
	if ((s = pick(avail)) == nullptr)
	    return nullptr;

	auto &clients = static_cast<Conn &>(**s).clients;

	if (path && sel == *s && !hint->reserveIdle())
	    return hint;
	for (C *c : clients) {
	    if (const uint n = c->reserveIdle(); n < least) {
		best = c;
		if (!(least = n))
		    break;
	    }
	}
	if (!best || (least && clients.size() < max((minconns +
	    avail - 1) / avail, 1U))) {
	    best = new C(dsp, (*s)->addr);
	    configure(*best, **s);
	    best->timeout(cto, rto);
	    clients.push_back(best);
	}
	if (least)
	    best->acquire();
	if (sel != *s)
	    old = exchange(sel, *s);
	hint = best;
	return best;
    }
    Server *newserver(const Sockaddr &sa) const override {
	return new Conn(sa);
    }
    void retime(Server &s) override {
	for (C *c : static_cast<Conn &>(s).clients) {
	    c->timeout(cto, rto);
	    c->proxy(proxyfor(s));
	}
    }

    Dispatcher &dsp;
};

#endif // ClientPool_h
