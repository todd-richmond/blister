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

#include "stdapi.h"
#include <filesystem>
#include <fstream>
#include <set>
#include <source_location>
#include <signal.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include "ClientPool.h"
#include "Config.h"
#include "Dispatch.h"
#include "Log.h"
#include "Resolver.h"
#include "TestUtil.h"
#include "Timing.h"
#include "TLSSocket.h"

const int RETRY = 100;
const int TIMEOUT = 10 * 1000;
static const tchar *const URI = T("/echo");

using AsyncPool = AsyncHTTPClientPool<AsyncHTTPTLSClient>;
using SyncPool = HTTPClientPool<HTTPTLSClient>;

static char *dbuf;
static uint dsz;
static bool tls;
static atomic<uint> active;

class HTTPTest: public Dispatcher {
public:
    using Dispatcher::Dispatcher;

    class DirectRequest: public AsyncHTTPClient::Request {
    public:
	DirectRequest(DispatchObj &parent, const Sockaddr &addr, uint tmt):
	    AsyncHTTPClient::Request(parent), client(parent, addr) {
	    client.tls(tls);
	    client.timeout(tmt, tmt);
	}
	void post(DispatchCallback cb, const tchar *path, const void *data,
	    ulong len) {
	    AsyncHTTPClient::Request::post(cb, client, path, data, len);
	}

    private:
	AsyncHTTPTLSClient client;
    };

    // POST a string to the server and verify that it is echoed back
    template<class R> class AsyncClient: public DispatchTimer {
    public:
	template<class... Args>
	AsyncClient(HTTPTest &ht, ulong n, Args &...args): DispatchTimer(ht),
	    nap(n), req(*this, args...) {
	    active++;
	}
	~AsyncClient() override { active--; }

	void start(ulong msec) { timeout(go, msec); }

    private:
	timing_t begin = 0;
	ulong nap;
	R req;

	DSP_DECLARE(AsyncClient, done);
	DSP_DECLARE(AsyncClient, go);
    };

    class EchoSocket: public HTTPTLSServer {
    public:
	using HTTPTLSServer::HTTPTLSServer;

    protected:
	void get(bool) override {
	    const char *host = attr("Host");

	    status(200, "text/plain");
	    reply(host ? host : "");
	}
	void post(void) override {
	    status(200, "application/octet-stream");
	    reply(postdata, postsz);
	}
    };

    using ListenSocket = SimpleDispatchListenSocket<HTTPTest, EchoSocket>;

    template<class R, class... Args>
    void connect(uint count, ulong delay, ulong nap, Args &...args);
    bool listen(const Sockaddr &sa, Sockaddr *bound = nullptr);
};

// blocking pool requests on their own thread
class SyncClient: public Thread {
public:
    SyncClient(SyncPool &p, ulong n, ulong s): nap(n), pool(p), stagger(s) {}

protected:
    int onStart(void) override;

private:
    ulong nap;
    SyncPool &pool;
    ulong stagger;
};

static atomic loops(LLONG_MAX);
static atomic_bool qflag;
static TestStats stats;

static inline bool loop_exit(void) {
    return loops.fetch_sub(1, memory_order_relaxed) <= 0 || qflag;
}

static ulong stagger(uint u, uint count, ulong delay, ulong nap) {
    return u * max(delay, nap / count);
}

// nullptr if the reply is the echoed data
static const tchar *check(uint sts, const char *data, ulong size) {
    if (sts != 200)
	return T("status");
    return samepayload(data, size, dbuf, dsz) ? nullptr : T("data");
}

static void good(timing_t usec) {
    stats.success(usec);
}

static void bad(const tstring &why) {
    stats.error();
    dtiming.add(T("error"), 0);
    dloge(T("client post="), why);
}

template<class R>
void HTTPTest::AsyncClient<R>::done(void) {
    if (req.err()) {
	bad(req.errstr());
    } else if (const tchar *why = check(req.status(), req.data(),
	req.size())) {
	bad(why);
    } else {
	good(Timing::now() - begin);
	if (!nap)
	    go();
	else
	    timeout(go, nap);
	return;
    }
    timeout(go, max(nap, (ulong)RETRY));
}

template<class R>
void HTTPTest::AsyncClient<R>::go(void) {
    if (loop_exit()) {
	erase();
	return;
    }
    begin = Timing::now();
    req.post({ *this, done }, URI, dbuf, dsz);
}

int SyncClient::onStart(void) {
    SyncPool::Request r(pool);

    msleep(stagger);
    while (!loop_exit()) {
	timing_t begin = Timing::now();

	if (r.post(URI, dbuf, dsz)) {
	    const HTTPTLSClient &hc = *r.client();
	    const tchar *why = check(hc.status(), hc.data(), hc.size());

	    if (!why) {
		good(Timing::now() - begin);
		if (nap)
		    msleep(nap);
		continue;
	    }
	    bad(why);
	} else {
	    bad(T("io"));
	}
	// reconnect in case the error left the keepalive stream out of step
	if (HTTPTLSClient *hc = r.client())
	    hc->close();
	msleep(max(nap, (ulong)RETRY));
    }
    return 0;
}

template<class R, class... Args>
void HTTPTest::connect(uint count, ulong delay, ulong nap, Args &...args) {
    for (uint u = 0; u < count; u++) {
	// NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
	auto *ac = new AsyncClient<R>(*this, nap, args...);

	ac->detach();
	ac->start(stagger(u, count, delay, nap));
    }
}

bool HTTPTest::listen(const Sockaddr &sa, Sockaddr *bound) {
    ListenSocket *ls = new ListenSocket(*this);

    if (ls->listen(sa) && (!bound || ls->sockname(*bound)))
	return true;	// -V::773
    delete ls;
    return false;
}

static void signal_handler(int) { qflag = true; }

static int fails;

static void check(bool ok,
    source_location loc = source_location::current()) {
    if (!ok) {
	++fails;
	tcerr << T("httptest:") << loc.line() << T(": check failed") << endl;
    }
}

/*
 * Forward proxy to origin that records request heads. Each request needs
 * user:pass: plain ones are relayed in origin form, CONNECT is tunneled
 */
class TestProxy {
public:
    explicit TestProxy(const Sockaddr &o): origin(o) {}
    ~TestProxy() { stop(); }

    const Sockaddr &address(void) const { return bound; }
    vector<string> heads(void) {
	const Locker lkr(mtx);

	return seen;
    }
    bool start(void) {
	Sockaddr sa(T("127.0.0.1"), (ushort)0, Sockaddr::TCP);

	if (!lsock.listen(sa) || !lsock.sockname(bound))
	    return false;
	acceptor = jthread([this] { run(); });
	return true;
    }
    void stop(void) {
	Locker lkr(mtx, false);
	Socket wake;

	if (!acceptor.joinable())
	    return;
	done = true;
	(void)wake.connect(bound);
	acceptor.join();
	lkr.lock();
	for (Socket *s : open)	// idle keepalive reads
	    s->shutdown();
	lkr.unlock();
	for (auto &t : conns)
	    t.join();
    }

private:
    static constexpr string_view crlf2 = "\r\n\r\n";

    static size_t bodylen(const string &head) {
	string low(head);

	ranges::transform(low, low.begin(), [](char c) {
	    return (char)tolower((uchar)c);
	});

	const size_t pos = low.find("\r\ncontent-length:");

	return pos == low.npos ? 0 : (size_t)atoll(low.c_str() + pos + 17);
    }
    static void pump(const Socket &from, Socket &to) {
	char buf[4096];
	int n;

	while ((n = from.read(buf, sizeof (buf))) > 0 && sendall(to, buf,
	    (size_t)n))
	    continue;
	to.shutdown(false, true);
    }
    static bool readhead(const Socket &s, string &buf, string &head) {
	size_t pos;

	while ((pos = buf.find(crlf2)) == buf.npos) {
	    char tmp[4096];
	    const int n = s.read(tmp, sizeof (tmp));

	    if (n <= 0)
		return false;
	    buf.append(tmp, (size_t)n);
	}
	head = buf.substr(0, pos + crlf2.size());
	buf.erase(0, head.size());
	return true;
    }
    static bool relaybody(const Socket &from, const Socket &to, string &buf,
	size_t len) {
	const size_t have = min(len, buf.size());

	if (!sendall(to, buf.data(), have))
	    return false;
	buf.erase(0, have);
	for (len -= have; len; ) {
	    char tmp[4096];
	    const int n = from.read(tmp, (uint)min(len, sizeof (tmp)));

	    if (n <= 0 || !sendall(to, tmp, (size_t)n))
		return false;
	    len -= (size_t)n;
	}
	return true;
    }
    static bool sendall(const Socket &s, const char *p, size_t n) {
	while (n) {
	    const int w = s.write(p, (uint)n);

	    if (w <= 0)
		return false;
	    p += w;
	    n -= (size_t)w;
	}
	return true;
    }

    void run(void) {
	for (;;) {
	    Socket c;

	    if (!lsock.accept(c) || done)
		return;
	    c.rtimeout(5000);
	    conns.emplace_back([this, s = std::move(c)] mutable {
		Locker lkr(mtx);

		if (done)
		    return;
		open.push_back(&s);
		lkr.unlock();
		serve(s);
		lkr.lock();
		erase(open, &s);
	    });
	}
    }
    void serve(Socket &c) {
	static constexpr string_view deny = "HTTP/1.1 407 Proxy Authentication "
	    "Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
	static constexpr string_view ok =
	    "HTTP/1.1 200 Connection established\r\n\r\n";
	string cbuf, obuf;
	Socket o;

	for (string head, rhead; readhead(c, cbuf, head); ) {
	    {
		const Locker lkr(mtx);

		seen.push_back(head);
	    }
	    if (!head.contains("\r\nProxy-Authorization: Basic "
		"dXNlcjpwYXNz\r\n")) {
		(void)sendall(c, deny.data(), deny.size());
		return;
	    }
	    if (!o.open()) {
		if (!o.connect(origin))
		    return;
		o.rtimeout(5000);
	    }
	    if (head.starts_with("CONNECT ")) {
		if (!sendall(c, ok.data(), ok.size()))
		    return;

		jthread t([&o, &c] { pump(o, c); });

		pump(c, o);
		t.join();
		return;
	    }

	    // GET http://host/path HTTP/1.1 to GET /path HTTP/1.1
	    const size_t sp1 = head.find(' '), sp2 = head.find(' ', sp1 + 1);
	    const size_t slash = head.find('/', head.find("//", sp1) + 2);

	    if (slash == head.npos || slash > sp2)
		return;
	    head.erase(sp1 + 1, slash - sp1 - 1);
	    if (!sendall(o, head.data(), head.size()) ||
		!relaybody(c, o, cbuf, bodylen(head)) ||
		!readhead(o, obuf, rhead) ||
		!sendall(c, rhead.data(), rhead.size()) ||
		!relaybody(o, c, obuf, bodylen(rhead)))
		return;
	}
    }

    atomic_bool done = false;
    jthread acceptor;
    Sockaddr bound;
    vector<jthread> conns;
    Socket lsock;
    Lock mtx;
    vector<Socket *> open;		// served sockets, under mtx
    const Sockaddr origin;
    vector<string> seen;
};

// one URL fetched through the Resolver; get() blocks the caller
class Probe: public DispatchObj {
public:
    Probe(HTTPTest &ht, Resolver &r, const tstring &url): DispatchObj(ht),
	client(*this, r, URL(url.c_str())), cv(mtx), req(*this) {}

    void proxy(shared_ptr<const HTTPProxy> p) { client.proxy(std::move(p)); }

    bool get(void) {
	req.send({ *this, done }, client, T("GET"), T("/"));

	const Locker lkr(mtx);

	while (!finished)
	    if (!cv.wait(5000))
		return false;
	finished = false;
	return true;
    }

    const AsyncHTTPClient::Request &result(void) const { return req; }

private:
    DSP_DECLARE(Probe, done) {
	const Locker lkr(mtx);

	finished = true;
	cv.broadcast();
    }

    AsyncHTTPTLSClient client;
    bool finished = false;
    Lock mtx;
    Condvar cv;
    AsyncHTTPClient::Request req;
};

// one plain client; send() then wait() blocks the caller
class AbortProbe: public DispatchObj {
public:
    AbortProbe(HTTPTest &ht, const Sockaddr &sa): DispatchObj(ht),
	client(*this, sa), cv(mtx), req(*this) {
	client.timeout(5000, 5000);
    }

    void abort(void) { client.abort(req); }
    const AsyncHTTPClient::Request &result(void) const { return req; }
    void send(void) { req.send({ *this, done }, client, T("GET"), T("/")); }
    bool wait(void) {
	const Locker lkr(mtx);

	while (!finished)
	    if (!cv.wait(5000))
		return false;
	finished = false;
	return true;
    }

private:
    DSP_DECLARE(AbortProbe, done) {
	const Locker lkr(mtx);

	finished = true;
	cv.broadcast();
    }

    AsyncHTTPClient client;
    bool finished = false;
    Lock mtx;
    Condvar cv;
    AsyncHTTPClient::Request req;
};

// abort fails a queued or written request at once and ignores a request
// that has since been sent again
static void aborttest(HTTPTest &ht, const Sockaddr &live) {
    Socket stall;			// never accepts: requests get no reply
    Sockaddr sa(T("127.0.0.1"), (ushort)0, Sockaddr::TCP), stalled;

    check(stall.listen(sa) && stall.sockname(stalled));
    {
	AbortProbe p(ht, stalled);
	const usec_t begin = uticks();

	p.send();
	p.abort();
	check(p.wait() && p.result().err() == ETIMEDOUT);
	p.send();
	this_thread::sleep_for(chrono::milliseconds(100));	// written
	p.abort();
	check(p.wait() && p.result().err() == ETIMEDOUT);
	check(uticks() - begin < 4000000UL);
    }

    AbortProbe p(ht, live);

    p.send();
    check(p.wait() && !p.result().err() && p.result().status() == 200);
    p.abort();
    p.send();
    check(p.wait() && !p.result().err() && p.result().status() == 200);
}

// requests through an AsyncHTTPClientPool; get() blocks the caller
template<class C>
class PoolProbe: public DispatchObj {
public:
    PoolProbe(HTTPTest &ht, AsyncHTTPClientPool<C> &p): DispatchObj(ht),
	cv(mtx), pool(p), req(*this, p) {}

    bool get(const tchar *path = T("/")) {
	req.get({ *this, done }, path);

	const Locker lkr(mtx);

	while (!finished)
	    if (!cv.wait(5000))
		return false;
	finished = false;
	return true;
    }

    uint numPending(void) const { return pending; }
    const AsyncHTTPClientPool<C>::Request &result(void) const {
	return req;
    }

private:
    DSP_DECLARE(PoolProbe, done) {
	const Locker lkr(mtx);

	pending = pool.numPending();
	finished = true;
	cv.broadcast();
    }

    bool finished = false;
    Lock mtx;
    Condvar cv;
    uint pending = 0;
    AsyncHTTPClientPool<C> &pool;
    AsyncHTTPClientPool<C>::Request req;
};

// async and blocking pools fail over from a refused server to a live one
template<class A, class S>
static void pooltest(HTTPTest &ht, Config &cfg, const Sockaddr &live,
    uint n) {
    const tstring addr(live.ipstr());
    const string &want(tstringtoastring(addr));
    auto apool = make_unique<AsyncHTTPClientPool<A>>(ht);
    auto spool = make_unique<HTTPClientPool<S>>();

    cfg.set(T("servers"), (addr + T("*3, 127.0.0.1:9")).c_str(), T("pool"));
    check(apool->refresh(T("pool")) && spool->refresh(cfg, T("pool")));
    {
	auto pp = make_unique<PoolProbe<A>>(ht, *apool);
	const auto &r = pp->result();

	check(pp->get(T("/invalid path")) && r.err() == EINVAL &&
	    !pp->numPending());
	for (uint u = 0; u < n; ++u) {
	    auto sr = make_unique<typename HTTPClientPool<S>::Request>(*spool);

	    check(pp->get() && !r.err() && r.status() == 200 &&
		r.address() == live && string_view(r.data(), r.size()) == want);
	    check(sr->get(T("/")) && sr->status() == 200 && string_view(
		sr->client()->data(), sr->client()->size()) == want);
	}
    }
    for (const ClientPool *p : { (ClientPool *)apool.get(),
	(ClientPool *)spool.get() }) {
	PrometheusWriter w(nullptr);

	p->metrics(w);

	const string &s = w.finish();

	check(s.ends_with("# EOF\n") &&
	    w.contenttype().ends_with("allow-utf-8"));
	check(s.contains(format("http_client_requests_total{{pool=\"pool\","
	    "server_address=\"{}\",server_port=\"{}\",code=\"2xx\"}} {}\n",
	    want, live.port(), n)) && s.contains(format(
	    "http_client_request_duration_seconds_count{{pool=\"pool\","
	    "server_address=\"{}\",server_port=\"{}\"}} {}\n", want,
	    live.port(), n)) && s.contains("http_client_active_requests{"
	    "pool=\"pool\"} 0\n"));
    }
    const SockaddrList loopback(T("localhost"), live.port());

    for (const auto &s : loopback) {
	if (s.val != live)
	    continue;

	const auto named = T("localhost") + addr.substr(addr.rfind(':'));
	auto pp = make_unique<PoolProbe<A>>(ht, *apool);
	const auto &r = pp->result();

	check(apool->servers(named) && pp->get() && !r.err() &&
	    r.address().requestedhost() == T("localhost"));
	break;
    }
    check(PrometheusWriter("text/plain; escaping=underscores").contenttype()
	.ends_with("underscores"));
    check(!spool->servers(T("127.0.0.1:1*abc")) &&	// bad entries keep the
	!spool->servers(T("127.0.0.1:1*0")) &&		// existing servers
	!spool->servers(T("127.0.0.1:1*inf")) &&
	!spool->servers(T("127.0.0.1:0")));
    cfg.set(T("maxconnections"), 1U, T("pool"));
    check(spool->refresh(cfg, T("pool")));
    {
	auto sr = make_unique<typename HTTPClientPool<S>::Request>(*spool);
	FastSemaphore finished;
	bool fetched = false;

	check(sr->get(T("/")) && sr->status() == 200);

	thread waiter([&spool, &fetched, &finished] {
	    typename HTTPClientPool<S>::Request w(*spool);

	    fetched = w.get(T("/")) && w.status() == 200;
	    finished.release();
	});

	check(!finished.try_acquire_for(50) && spool->numPending() == 1);
	cfg.set(T("maxconnections"), 0U, T("pool"));
	check(spool->refresh(cfg, T("pool")));
	check(finished.try_acquire_for(5000));
	sr.reset();
	waiter.join();
	check(fetched);
    }
    check(!apool->numPending() && !spool->numPending());
    for (const tchar *key : { T("http::connect(pool)"), T("http::get(pool)"),
	T("http::retry(pool)"), T("http::wait(pool)") }) {
	check(ranges::any_of(dtiming.snapshot(), [key](const auto &row) {
	    return row.key == key;
	}));
    }
}

// every client type reaches live through a proxy: absolute form for http and
// CONNECT for TLS; wrong credentials get 407
static void proxytest(HTTPTest &ht, Config &cfg, Resolver &res,
    vector<unique_ptr<Probe>> &kept, const Sockaddr &live, bool secure) {
    using A = AsyncHTTPTLSClient;
    using S = HTTPTLSClient;
    TestProxy px(live);
    const tchar *sect = T("proxypool");

    if (!px.start()) {
	check(false);
	return;
    }

    const string port(to_string((uint)live.port()));
    const string want(tstringtoastring(live.ipstr()));
    const string named("local.test:" + port);
    const tstring purl(astringtotstring(format("http://127.0.0.1:{}",
	px.address().port())));
    const URL proxyurl(purl.c_str());
    const auto goodpx = HTTPProxy::make(proxyurl, T("user"), T("pass"));
    const auto badpx = HTTPProxy::make(proxyurl, T("user"), T("nope"));
    const auto line = [&](const string &host) {
	return secure ? "CONNECT " + host + " HTTP/1.1\r\n" : "GET http://" +
	    host + "/ HTTP/1.1\r\n";
    };
    const auto last = [&](const string &host) {
	const auto h = px.heads();

	return !h.empty() && h.back().starts_with(line(host)) &&
	    h.back().contains("\r\nProxy-Authorization: Basic "
	    "dXNlcjpwYXNz\r\n");
    };

    check(goodpx && badpx && !HTTPProxy::make(URL(T("ftp://localhost:21")),
	T("")) && !HTTPProxy::make(URL(T("https://localhost:21"))));
    {
	S c, d;

	c.tls(secure);
	c.proxy(goodpx);
	check(c.connect(live, true) && c.get(T("/")) && c.status() == 200 &&
	    string_view(c.data(), c.size()) == want && last(want));
	d.tls(secure);
	d.proxy(badpx);
	if (secure) {
	    check(!d.connect(live, true) && d.status() == 407 &&
		d.err() == EACCES);
	} else {
	    check(d.connect(live, true) && d.get(T("/")) && d.status() == 407);
	}
	// reconnects within a request must not lose it to the CONNECT
	c.close();
	check(c.get(T("/")) && c.status() == 200 &&
	    string_view(c.data(), c.size()) == want && last(want));
	c.close();
	check(!secure || (c.sendbegin(T("POST"), T("/")) &&	// relays only
	    c.sendchunk("body", 4) && c.sendend() && c.status() == 200 &&
	    last(want)));					// tunnels
    }
    check(HTTPProxy::make(URL((T("http://user:pass@") + purl.substr(7))
	.c_str()))->auth == goodpx->auth);
    for (const auto &[px2, e] : {pair(goodpx, 0), pair(badpx, secure ?
	EACCES : 0)}) {
	const tstring url(astringtotstring(string(secure ? "https" : "http") +
	    "://" + named + "/"));
	const auto &p = kept.emplace_back(make_unique<Probe>(ht, res, url));
	const auto &r = p->result();

	p->proxy(px2);
	check(p->get() && r.err() == e);
	if (px2 == goodpx) {
	    check(r.status() == 200 && string_view(r.data(), r.size()) ==
		named && last(named));
	} else if (!secure) {
	    check(r.status() == 407);
	}
    }
    cfg.set(T("servers"), live.ipstr().c_str(), sect);
    cfg.set(T("proxy.url"), purl.c_str(), sect);
    cfg.set(T("proxy.user"), T("user"), sect);
    cfg.set(T("proxy.pass"), T("pass"), sect);
    cfg.set(T("tls.enable"), secure, sect);
    {
	auto apool = make_unique<AsyncHTTPClientPool<A>>(ht);
	auto spool = make_unique<HTTPClientPool<S>>();
	auto pp = make_unique<PoolProbe<A>>(ht, *apool);
	const auto &r = pp->result();
	size_t seen;
	string sbody;
	// a pool refresh reaches idle clients, so the request is not kept
	const auto fetch = [&](uint sts) {
	    HTTPClientPool<S>::Request sr(*spool);
	    const bool ok = pp->get() && r.status() == sts && sr.get(T("/")) &&
		sr.status() == sts;

	    sbody.assign(ok ? sr.client()->data() : "", ok ? sr.client()->size() :
		0);
	    return ok;
	};

	check(apool->refresh(sect) && spool->refresh(cfg, sect));
	check(fetch(200) && string_view(r.data(), r.size()) == want &&
	    sbody == want && last(want));
	if (!secure) {
	    cfg.set(T("pathprefix"), T("/base"), sect);
	    check(apool->refresh(sect) && pp->get() && !r.err() &&
		last(want + "/base"));
	    cfg.set(T("pathprefix"), T(""), sect);
	    check(apool->refresh(sect) && pp->get() && !r.err() && last(want));
	    cfg.set(T("proxy.pass"), T("nope"), sect);
	    check(apool->refresh(sect) && spool->refresh(cfg, sect) &&
		fetch(407));
	    cfg.set(T("proxy.pass"), T("pass"), sect);
	    check(apool->refresh(sect) && spool->refresh(cfg, sect) &&
		fetch(200));
	}
	seen = px.heads().size();
	cfg.set(T("proxy.url"), T("ftp://localhost:21"), sect);
	check(!apool->refresh(sect) && !spool->refresh(cfg, sect) &&
	    fetch(200) && (secure || px.heads().size() == seen + 2));
	check(apool->servers({}) && pp->get() && r.err() == ESRCH);
    }
    {
	HTTPClientPool<S> direct;
	const size_t seen = px.heads().size();

	cfg.set(T("proxy.url"), T(""), sect);
	check(direct.refresh(cfg, sect));

	HTTPClientPool<S>::Request dr(direct);

	check(dr.get(T("/")) && dr.status() == 200 && px.heads().size() == seen);
    }
}

static void standalone(const Sockaddr &live, const Sockaddr &local) {
    HTTPClient a, b;
    Socket peer, reserved;
    Sockaddr refused;
    PrometheusWriter w(nullptr);
    constexpr string_view family = "# TYPE http_client_requests counter\n";

    check(a.connect(live, true) && a.get(T("/")));
    const tchar *ctype = a.response(T("Content-Type"));
    // cppcheck-suppress nullPointerRedundantCheck
    const tstring saved(ctype ? ctype : T(""));

    check(a.post(T("/"), "body", 4) && saved == T("text/plain") &&
	a.response(T("Content-Type")) &&
	tstring_view(a.response(T("Content-Type"))) ==
	T("application/octet-stream"));
    check(peer.connect(live) && b.connect(peer, true));
    b.timeout(1000, 1000);
    check(b.sendbegin(T("POST"), T("/")) && peer.shutdown(false, true) &&
	!b.sendchunk("body", 4));
    (void)b.sendend();

    check(reserved.bind(local) && reserved.sockname(refused));
    check(!a.connect(refused, true, 100) && !a.post(T("/"), "body", 4));
    a.metrics(w);
    b.metrics(w);

    const string &s = w.finish();
    const size_t first = s.find(family);

    check(first != s.npos && s.find(family, first + family.size()) == s.npos);
    for (const auto &ep : {refused, live}) {
	const string labels = format(R"(server_address="{}",server_port="{}")",
	    tstringtoastring(ep.ipstr()), ep.port());

	check(s.contains("http_client_requests_total{" + labels +
	    ",code=\"2xx\"} 0\n") && s.contains("http_client_requests_total{" +
	    labels + ",error_type=\"socket\"} 1\n") &&
	    s.contains("http_client_request_body_size_bytes_total{" + labels +
	    "} 0\n"));
    }
}

static void urltest(void) {
    const URL u(T("http://us%40er:p%3Ass@[::1]:8080/a%20b?x=1#frag"));
    const URL v(T("http://user@proxy:3128/a@b"));
    const tstring raw(T("a b/c~\u00e9")), esc(URL::escape(raw, T("/")));
    tstring dec(esc);

    check(u.user() == T("us@er") && u.pass() == T("p:ss") &&
	u.host() == T("::1") && u.port() == 8080 && u.path() == T("/a b") &&
	u.fullpath() == T("http://[::1]:8080/a%20b?x=1"));
    check(v.user() == T("user") && v.pass().empty() && v.host() ==
	T("proxy") && v.port() == 3128 && v.rawpath() == T("/a@b"));
    URL::unescape(dec, false);
    check(esc == T("a%20b/c~%C3%A9") && dec == raw &&
	URL::escape(T("a/b+c")) == T("a%2Fb%2Bc"));
}

// oversized Content-Length and chunk sizes fail with EFBIG
static void bigtest(void) {
    static constexpr string_view replies[] = {
	"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20000000\r\n"
    };
    Sockaddr sa(T("127.0.0.1"), (ushort)0, Sockaddr::TCP), bound;
    Socket ls;

    check(ls.listen(sa) && ls.sockname(bound));
    for (const auto reply : replies) {
	HTTPClient hc;
	jthread peer([&ls, reply] {
	    char buf[1024];
	    Socket s;

	    if (ls.accept(s) && s.read(buf, sizeof (buf)) > 0)
		(void)s.write(reply.data(), (uint)reply.size());
	});

	check(hc.connect(bound) && !hc.get(T("/")) && hc.err() == EFBIG);
	peer.join();
    }
}

// pools retry 503 only for idempotent methods, don't retry EFBIG, expire
// idle clients and split a name's weight over its addresses
static void retrytest(HTTPTest &ht, Config &cfg) {
    static constexpr string_view busy =
	"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n";
    static constexpr string_view big =
	"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n";
    static constexpr string_view replies[] = { busy,
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", big, busy,
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", busy, big,
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nc",
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nd"
    };
    class Weights: public HTTPClientPool<> {
    public:
	double total(void) const {
	    double t = 0;

	    for (const auto &s : srvs)
		t += s->weight;
	    return t;
	}
    };
    Sockaddr sa(T("127.0.0.1"), (ushort)0, Sockaddr::TCP), bound;
    Socket ls;
    atomic<uint> accepts = 0;
    Weights w;

    check(w.servers(T("localhost:1*3")) && w.total() > 2.999 &&
	w.total() < 3.001);
    check(ls.listen(sa) && ls.sockname(bound));
    cfg.set(T("servers"), bound.ipstr().c_str(), T("retry"));
    cfg.set(T("maxconnections"), 1U, T("retry"));

    jthread peer([&ls, &accepts] {
	char buf[4096];
	size_t next = 0;

	while (next < size(replies)) {
	    Socket s;

	    if (!ls.accept(s))
		return;
	    accepts++;
	    while (next < size(replies) && s.read(buf, sizeof (buf)) > 0) {
		(void)s.write(replies[next].data(),
		    (uint)replies[next].size());
		next++;
	    }
	}
    });

    {
	AsyncHTTPClientPool<AsyncHTTPClient> apool(ht);
	auto pp = make_unique<PoolProbe<AsyncHTTPClient>>(ht, apool);
	const auto &r = pp->result();

	check(apool.refresh(T("retry")));
	check(pp->get() && r.status() == 200 && string_view(r.data(),
	    r.size()) == "a");
	check(pp->get() && r.err() == EFBIG);
    }
    {
	HTTPClientPool<> spool;
	HTTPClientPool<>::Request r1(spool), r2(spool);

	check(spool.refresh(cfg, T("retry")));
	check(r1.get(T("/")) && r1.status() == 200 && r1.address() ==
	    bound && string_view(r1.client()->data(), r1.client()->size()) ==
	    "b");
	check(r1.post(T("/"), "x", 1) && r1.status() == 503);
	check(!r1.get(T("/")) && r1.err() == EFBIG);
	cfg.set(T("idletimeout"), 1U, T("retry"));
	check(spool.refresh(cfg, T("retry")));
	check(r1.get(T("/")) && string_view(r1.client()->data(),
	    r1.client()->size()) == "c" && accepts == 3);
	r1.release();		// else r2 waits for maxconnections
	check(!r1.client());
	msleep(20);
	check(r2.get(T("/")) && string_view(r2.client()->data(),
	    r2.client()->size()) == "d" && accepts == 4);
    }
    peer.join();
}

// connect(URL) picks TLS from the scheme and Host from the URL
static void urlconnect(const Sockaddr &live, bool secure) {
    const tstring port(astringtotstring(to_string((uint)live.port())));
    const URL http((T("http://127.0.0.1:") + port + T("/")).c_str());
    const URL https((T("https://127.0.0.1:") + port + T("/")).c_str());
    const string want = format("127.0.0.1:{}", live.port());
    HTTPClient plain;
    HTTPTLSClient tlsc;

    check(!plain.connect(https) && plain.err() == EPROTONOSUPPORT);
    if (secure) {
	check(tlsc.connect(https) && tlsc.secure() && tlsc.get(T("/")) &&
	    string_view(tlsc.data(), tlsc.size()) == want);
    } else {
	check(plain.connect(http) && plain.get(T("/")) &&
	    string_view(plain.data(), plain.size()) == want);
    }
}

// registries, handles, double gauges, seconds defaults and type clashes
static void promtest(void) {
    static constexpr PrometheusLabel path[] = {{"path", "/a"}};
    PrometheusMetrics cntrs(PrometheusWriter::Counter);
    PrometheusMetrics gauges(PrometheusWriter::Gauge);
    PrometheusMetrics gdists(PrometheusWriter::GaugeHistogram,
	PrometheusMetrics::DurationBounds, "seconds");
    PrometheusMetrics sums(PrometheusWriter::Summary, {}, "seconds");
    PrometheusMetrics::Series &h = tdstats.series("httptest_duration", path);
    PrometheusWriter w(nullptr), u("x; escaping=underscores");

    cntrs.add("hits", 3);
    cntrs.series("hits").add(2U);
    cntrs.add("hits", -1);			// counters never decrease
    cntrs.add("hits", -0.5);
    cntrs.add("bytes", 1);
    cntrs.add("bytes", 0.5);
    gauges.set("temp", 21.5);
    gauges.add("temp", 0.25);
    gdists.add("inflight", 0.5);
    gdists.add("inflight", 7);
    gdists.remove("inflight", 0.5);
    gdists.add("queued", 500ms);		// binary exact so gsum is too
    gdists.add("queued", chrono::seconds(3));
    gdists.remove("queued", 500ms);
    sums.describe({"payload", "Payload \"size\"", "bytes"});
    sums.add("payload", 1000ULL);
    h.add(0.003);
    h.add(0.2);
    h.record(mticks() - 1500);
    w.counter({"clash"}, 1);
    w.gauge({"clash"}, 2.0);
    w.stateset({"mode"}, {{"on", true}, {"off", false}}, path);
    w.process();
    u.gauge({"1a-b"}, 1);
    cntrs.report(w);
    gauges.report(w);
    gdists.report(w);
    sums.report(w);
    tdstats.report(w);

    const string &s = w.finish();

    check(&h == &tdstats.series("httptest_duration", path));
    check(u.finish().contains("\n_a_b 1\n"));
    check(s.contains("bytes_total 1.5\n") &&
	s.contains("mode{path=\"/a\",mode=\"on\"} 1\n") &&
	s.contains("process_cpu_seconds_total ") &&
	s.contains("# TYPE process_resident_memory_bytes gauge\n") &&
	s.contains("process_start_time_seconds ") &&
	s.contains("process_open_fds ") && s.contains("process_max_fds "));
    check(s.contains("hits_total 5\n") && s.contains("temp 21.75\n") &&
	s.contains("clash_total 1\n") && !s.contains("clash 2"));
    check(s.contains("inflight_seconds_bucket{le=\"10\"} 1\n") &&
	s.contains("inflight_seconds_bucket{le=\"0.5\"} 0\n") &&
	s.contains("inflight_seconds_gsum 7\n") &&
	s.contains("queued_seconds_bucket{le=\"0.5\"} 0\n") &&
	s.contains("queued_seconds_bucket{le=\"5\"} 1\n") &&
	s.contains("queued_seconds_gsum 3\n"));
    check(s.contains("# HELP payload_bytes Payload \\\"size\\\"\n") &&
	s.contains("payload_bytes_count 1\n") &&
	s.contains("payload_bytes_sum 1000\n"));
    check(s.contains("# UNIT httptest_duration_seconds seconds\n") &&
	s.contains("httptest_duration_seconds_bucket{path=\"/a\",le=\"0.005\"} "
	"1\n") && s.contains("httptest_duration_seconds_bucket{path=\"/a\","
	"le=\"0.25\"} 2\n") && s.contains("httptest_duration_seconds_bucket{"
	"path=\"/a\",le=\"2.5\"} 3\n") &&
	s.contains("httptest_duration_seconds_count{path=\"/a\"} 3\n"));
    check(PrometheusMetrics::sizelabel(0).value == "0" &&
	PrometheusMetrics::sizelabel(32ULL << 10).value == "0-32Kb" &&
	PrometheusMetrics::sizelabel((32ULL << 10) + 1).value == "32Kb-128Kb");
}

#ifndef _WIN32
// Self-signed localhost/127.0.0.1 certificate (EC P-256, expires 2126)
static const char TESTCERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBmzCCAUGgAwIBAgIUYiNYvOdF7Q8Rxlc3wLqZFCo04rgwCgYIKoZIzj0EAwIw\n"
    "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyOTIyMDkxNloYDzIxMjYxMjA1\n"
    "MjIwOTE2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAASRVL862V897RHfQgUQYT88i2OHGPDEbsNoiypYJHaxiLbsNSu1MOS7\n"
    "uc1mxJIxm7WyYigLw8Te7UWTbXGUxzHvo28wbTAdBgNVHQ4EFgQUtH7DWwBOlAQb\n"
    "V0hw+TcaTn81wM0wHwYDVR0jBBgwFoAUtH7DWwBOlAQbV0hw+TcaTn81wM0wGgYD\n"
    "VR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI\n"
    "zj0EAwIDSAAwRQIhANUQ7taStigQw8x5TtO9qevUiPQi4YIuzWY09UJZd9HhAiAU\n"
    "QsnK+5R9umSAmv2gPrs2uXzAvhKu25WzsCkIVVi6mw==\n"
    "-----END CERTIFICATE-----\n";
static const char TESTKEY[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3u12aHN16PZWEtY8\n"
    "tMPpvm2TcOQxEXIlntvqoyTI2yqhRANCAASRVL862V897RHfQgUQYT88i2OHGPDE\n"
    "bsNoiypYJHaxiLbsNSu1MOS7uc1mxJIxm7WyYigLw8Te7UWTbXGUxzHv\n"
    "-----END PRIVATE KEY-----\n";

// Certificate verification: trusted only via tls.cacertfile, name must match
static void verifytest(const Sockaddr &bound) {
    const tstring crt(T("httptest.crt")), key(T("httptest.key"));
    Config cfg;
    tstring err;
    TLSContext trust(false), none(false);

    ofstream(crt.c_str()) << TESTCERT;
    ofstream(key.c_str()) << TESTKEY;
    cfg.set(T("tls.enable"), true, T("srv"));
    cfg.set(T("tls.certfile"), crt.c_str(), T("srv"));
    cfg.set(T("tls.keyfile"), key.c_str(), T("srv"));
    cfg.set(T("tls.cacertfile"), crt.c_str(), T("trust"));
    check(HTTPTLSServer::tlsctx.init(cfg, T("srv"), err) &&
	trust.init(cfg, T("trust"), err) && none.init(cfg, T("none"), err));

    const auto dial = [&](TLSContext &ctx, const tchar *name) {
	HTTPTLSClient hc(ctx);
	Sockaddr sa(bound);

	sa.requestedhost(name);
	hc.tls(true);
	hc.timeout(5000, 5000);
	return hc.connect(sa, false, 5000);
    };

    check(dial(trust, T("localhost")));
    check(dial(trust, T("127.0.0.1")));
    check(!dial(trust, T("wrong.test")));
    check(!dial(none, T("localhost")));
    (void)tunlink(crt.c_str());
    (void)tunlink(key.c_str());
}
#endif

#ifndef _WIN32
// prefork workers recycle after worker.maxrequests; X-File POST obeys http.shm
static void mptest(const char *uhttpd) {
    error_code ec;
    string dir((filesystem::temp_directory_path(ec) /
	"mphttptest.XXXXXX").string());
    const int before = fails;
    set<string, less<>> pids;
    const ushort port = (ushort)(20000 + getpid() % 20000);
    const Sockaddr sa(T("127.0.0.1"), port);

    if (!mkdtemp(dir.data())) {
	++fails;
	return;
    }
    ofstream(dir + "/f") << "abc";

    const auto start = [&](const char *extra) {
	HTTPClient hc;
	pid_t pid;

	ofstream(dir + "/httpd.cfg") << "[http]\nhost = 127.0.0.1:" << port <<
	    '\n' << extra << "\n[worker]\ncount = 2\nmaxrequests = 10\n"
	    "[watch]\ninterval = 1\n";
	if ((pid = fork()) == 0) {
	    const int fd = open((dir + "/log").c_str(), O_WRONLY | O_CREAT |
		O_TRUNC, 0600);

	    if (fd < 0)
		_exit(127);
	    dup2(fd, 1);
	    dup2(fd, 2);
	    execl(uhttpd, uhttpd, "--installdir", dir.c_str(), "--lockfile",
		(dir + "/httpd.pid").c_str(), (char *)nullptr);
	    _exit(127);
	}
	for (int i = 0; i < 50; ++i) {
	    if (hc.connect(sa, false, 1000) && hc.get(T("/check")) &&
		hc.status() == 200)
		break;
	    msleep(100);
	}
	msleep(300);			// let the watcher see the workers serving
	return pid;
    };
    const auto post = [&](uint &status) {
	HTTPClient hc;

	hc.timeout(5000, 5000);
	hc.header("X-File", dir + "/f");
	check(hc.connect(sa, false, 5000) && hc.post(T("/post"), "", 0));
	status = hc.status();
	return string(hc.data(), hc.size());
    };
    const auto stop = [](pid_t pid) {
	kill(pid, SIGTERM);
	waitpid(pid, nullptr, 0);
    };
    uint status;
    pid_t pid = start("");

    for (int i = 0; i < 25; ++i) {
	HTTPClient hc;

	if (hc.connect(sa, false, 5000) && hc.get(T("/pid")))
	    pids.emplace(hc.data(), hc.size());
    }
    check(pids.size() >= 3);
    check(post(status) == dir + "/f 3 294" && status == 200);
    stop(pid);
    pid = start("shm = false");
    (void)post(status);
    check(status == 403);
    stop(pid);
    if (fails != before)
	tcerr << ifstream(dir + "/log").rdbuf();
    filesystem::remove_all(dir);
}
#endif

// Resolver names, IDN A-labels in Host and https URLs defaulting to TLS
static int unit(HTTPTest &ht, Config &cfg) {
    const tstring hosts(T("httptest.hosts"));
    const tchar *sect = T("dns.resolver.test");
    vector<unique_ptr<Probe>> kept;
    string longidn;
    Resolver res;
    tstring err;
    Sockaddr bound, sa(T("127.0.0.1"), (ushort)0, Sockaddr::TCP);

    ofstream(hosts.c_str()) << "127.0.0.1 local.test xn--bcher-kva.example\n";
    cfg.set(T("hosts"), hosts.c_str(), sect);
    cfg.set(T("nameservers"), T("127.0.0.1:9"), sect);
    if (!ht.start(4) || !ht.listen(sa, &bound)) {
	tcerr << T("httptest: unable to start") << endl;
	return 1;
    }
    standalone(bound, sa);
    {
	HTTPClient c;

	check(c.connect(bound, true));
	for (uint n : { 256U, 257U, 0U, 1U }) {
	    string data(n, '\0');

	    if (n)
		data.back() = 'x';
	    check(c.post(URI, data.data(), n) && c.status() == 200 &&
		samepayload(c.data(), c.size(), data.data(), n));
	}
    }
    urltest();
    promtest();
    bigtest();
    urlconnect(bound, false);
    res.init(ht, T("test"));
    res.refresh();

    // the server echoes the Host header it received
    const auto fetch = [&](const char *scheme, const string &name, const
	char *seen, int e = 0) {
	const string port(to_string((uint)bound.port()));
	const string host(string(seen) + ':' + port);
	const string url(string(scheme) + "://" + name + ':' + port + '/');

	kept.push_back(make_unique<Probe>(ht, res, astringtotstring(url)));

	Probe &p = *kept.back();

	for (int i = 0; i < (e ? 1 : 2); ++i) {	// the second reuses the socket
	    const auto &r = p.result();

	    check(p.get());
	    check(r.err() == e);
	    if (!e) {
		check(r.status() == 200 &&
		    string_view(r.data(), r.size()) == host);
		check(ranges::distance(r.responses()) > 0 &&
		    ranges::all_of(r.responses(), [&](const auto &h) {
			return r.response(h.first);
		    }));
	    }
	}
    };

    fetch("http", "local.test", "local.test");
    if (!Resolver::domain_to_ace("\xc3\xbc.example").empty())
	fetch("http", "b\xc3\xbc" "cher.example", "xn--bcher-kva.example");
    for (uint u = 0; u < 64; ++u)		// A-label over 63 octets
	longidn += "\xc3\xbc";
    fetch("http", longidn, "", EINVAL);
    aborttest(ht, bound);
    pooltest<AsyncHTTPClient, HTTPClient>(ht, cfg, bound, 8);
    retrytest(ht, cfg);
    proxytest(ht, cfg, res, kept, bound, false);
    cfg.set(T("tls.enable"), true, HTTPServerSocket::section());
    cfg.set(T("tls.verify"), false, HTTPServerSocket::section());
    cfg.set(T("tls.sshkey"), false, HTTPServerSocket::section());
    if (TLSContext::client().init(cfg, HTTPServerSocket::section(), err) &&
	HTTPTLSServer::tlsctx.init(cfg, HTTPServerSocket::section(), err)) {
	fetch("https", "local.test", "local.test");
	urlconnect(bound, true);
	cfg.set(T("tls.enable"), true, T("pool"));
	pooltest<AsyncHTTPTLSClient, HTTPTLSClient>(ht, cfg, bound, 4);
	proxytest(ht, cfg, res, kept, bound, true);
#ifndef _WIN32
	verifytest(bound);
#endif
    }
    kept.clear();
    ht.stop();
    (void)tunlink(hosts.c_str());
    if (!fails)
	tcout << T("httptest: ok") << endl;
    return fails != 0;
}

int tmain(int argc, const tchar * const argv[]) {
    bool client = true, fast = false, server = true, sync = false;
    ulong delay = 0, tmt = TIMEOUT, nap = 0;
    TestSocketPath endpoint;
    Config config;
    HTTPTest ht(config);
    const tchar *host = nullptr;
    int i;
    const tchar *path = T("echo this short test string as quickly as possible");
    Sockaddr bound, sa;
    uint sockets = 20, threads = 20;
    unique_ptr<AsyncPool> apool;
    unique_ptr<SyncPool> spool;
    vector<unique_ptr<SyncClient>> syncs;

    // each request is logged at info
    dlog.level(Log::Note);

    for (i = 1; i < argc; i++) {
	if (!tstricmp(argv[i], T("-b"))) {
	    sync = true;
	} else if (!tstricmp(argv[i], T("-c"))) {
	    server = false;
	} else if (!tstricmp(argv[i], T("-d")) && i + 1 < argc) {
	    delay = tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-e")) && i + 1 < argc) {
	    sockets = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-f"))) {
	    fast = true;
	} else if (!tstricmp(argv[i], T("-h")) && i + 1 < argc) {
	    host = argv[++i];
	} else if (!tstricmp(argv[i], T("-l")) && i + 1 < argc) {
	    loops = atoi<llong>(argv[++i]);
#ifndef _WIN32
	} else if (!tstricmp(argv[i], T("-m")) && i + 1 < argc) {
	    mptest(argv[++i]);
	    return fails != 0;
#endif
	} else if (!tstricmp(argv[i], T("-p")) && i + 1 < argc) {
	    threads = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-s"))) {
	    client = false;
	} else if (!tstricmp(argv[i], T("-ssl"))) {
	    tls = true;
	} else if (!tstricmp(argv[i], T("-t")) && i + 1 < argc) {
	    tmt = tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-u"))) {
	    return unit(ht, config);
	} else if (!tstricmp(argv[i], T("-v"))) {
	    dlog.level(dlog.level() < Log::Trace ?
		Log::Level(dlog.level() + 1) : Log::Trace);
	} else if (!tstricmp(argv[i], T("-w")) && i + 1 < argc) {
	    nap = tstrtoul(argv[++i], nullptr, 10);
	} else if (*argv[i] != '-') {
	    path = argv[i];
	} else {
	    tcerr << T("Usage: httptest\n")
		T("\t[-b]\t\tblocking HTTPClientPool threads\n")
		T("\t[-c]\n")
		T("\t[-d delay]\n")
		T("\t[-f]\t\tfast direct async HTTP clients\n")
		T("\t[-h host[:port]]\n")
		T("\t[-e clients]\n")
		T("\t[-l loops]\n")
		T("\t[-m uhttpd]\t\tprefork server test (Unix)\n")
		T("\t[-p threads]\n")
		T("\t[-s]\n")
		T("\t[-ssl]\n")
		T("\t[-t timeout]\n")
		T("\t[-u]\n")
		T("\t[-v*]\n")
		T("\t[-w wait]\n")
		T("\tdatafile | datastr") << endl;
	    return 1;
	}
    }
    if (fast && sync) {
	tcerr << T("httptest: -o cannot be combined with -b") << endl;
	return 1;
    }
    if ((dbuf = loaddata(T("httptest"), path, dsz)) == nullptr)
	return 1;
    if (!endpoint.set(T("httptest"), host, T("unix:./http.sock"),
	client && server))
	return 1;
    if (!sa.set(host)) {
	tcerr << T("httptest: unknown host ") << host << endl;
	return 1;
    }
    if (!sa.port())
	sa.port(8888);
    signal(SIGINT, signal_handler);
    setlimits();
    if (dlog.level() >= Log::Debug)
	dlog.buffer(true);
    if (!ht.start(threads, 32 * 1024)) {
	tcerr << T("httptest: unable to start ") << host << endl;
	return 1;
    }
    if (tls) {
	tstring err;

	// test servers use self-signed certs
	config.set(T("tls.enable"), true, HTTPServerSocket::section());
	config.set(T("tls.verify"), false, HTTPServerSocket::section());
	config.set(T("tls.sshkey"), false, HTTPServerSocket::section());
	if (!TLSContext::client().init(config, HTTPServerSocket::section(),
	    err) || (server && !HTTPTLSServer::tlsctx.init(config,
	    HTTPServerSocket::section(), err))) {
	    tcerr << T("httptest: ") << err << endl;
	    ht.stop();
	    return 1;
	}
    }
    if (server && !ht.listen(sa, &bound)) {
	ht.stop();
	return 1;
    }
    if (client) {
	dlogi(Log::mod(T("http")), Log::cmd(T("httptest")), Log::kv(T("addr"),
	    sa.str()), Log::kv(T("data"), path));
	dlog.flush();
	if (sa.host() == T("*"))
	    sa.host(T("localhost"));
	else if (server)
	    sa = bound;		// a name may resolve to unlistened addresses
	config.set(T("connecttimeout"), (uint)tmt);
	config.set(T("iotimeout"), (uint)tmt);
	config.set(T("minconnections"), sockets);
	config.set(T("servers"), sa.str().c_str());
	config.set(T("tls.enable"), tls);
	if (sync) {
	    spool = make_unique<SyncPool>();
	    if (!spool->refresh(config, nullptr))
		qflag = true;
	    for (uint u = 0; !qflag && u < sockets; u++) {
		syncs.push_back(make_unique<SyncClient>(*spool, nap,
		    stagger(u, sockets, delay, nap)));
		if (!syncs.back()->start()) {
		    tcerr << T("httptest: unable to start thread") << endl;
		    qflag = true;
		    break;
		}
	    }
	} else if (fast) {
	    const uint timeout = (uint)tmt;

	    ht.connect<HTTPTest::DirectRequest>(sockets, delay, nap, sa, timeout);
	} else {
	    apool = make_unique<AsyncPool>(ht);
	    if (apool->refresh(nullptr))
		ht.connect<AsyncPool::Request>(sockets, delay, nap, *apool);
	    else
		qflag = true;
	}
	Thread::MainThread.priority(10);
	stats.start();
	do {
	    if (ht.waitForMain(1000))
		break;
	    stats.print(!qflag && loops.load(memory_order_relaxed) <= 0);
	} while (loops.load() > 0 && !qflag);
	// the server and clients must outlive all in flight requests
	for (const auto &t : syncs)
	    t->wait();
	for (int n = 0; active && n < 100; n++)
	    msleep(50);
	apool.reset();		// async clients delete on the running dispatcher
	spool.reset();
    } else {
	while (!qflag && !ht.waitForMain(1000))
	    continue;
    }
    ht.stop();
    if (client)
	stats.print(true);
    delete [] dbuf;
    tcout << dtiming.data() << endl;
    return qflag ? -1 : stats.failed() ? 1 : 0;
}
