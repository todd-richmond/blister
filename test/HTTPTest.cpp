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
#include <fstream>
#include <source_location>
#include <signal.h>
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

// one URL fetched through the Resolver; get() blocks the caller
class Probe: public DispatchObj {
public:
    Probe(HTTPTest &ht, Resolver &r, const tstring &url): DispatchObj(ht),
	client(*this, r, URL(url.c_str())), cv(mtx), req(*this) {}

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

static void standalone(const Sockaddr &live, const Sockaddr &local) {
    HTTPClient a, b;
    Socket peer, reserved;
    Sockaddr refused;
    PrometheusWriter w(nullptr);
    constexpr string_view family = "# TYPE http_client_requests counter\n";

    check(a.connect(live, true) && a.get(T("/")));
    const auto saved = a.responses();

    check(a.post(T("/"), "body", 4) && saved.contains(T("Content-Type")) &&
	saved.find(T("Content-Type"))->second == T("text/plain") &&
	a.response(T("Content-Type")) &&
	tstring_view(a.response(T("Content-Type"))) ==
	T("application/octet-stream"));
    check(peer.connect(live) && b.connect(peer, true));
    b.timeout(1000, 1000);
    check(b.sendbegin(T("POST"), T("/")) && peer.shutdown(false, true) &&
	!b.sendchunk("body", 4));
    (void)b.sendend();

    check(reserved.bind(local) && reserved.sockname(refused));
    check(!a.connect(refused, true, 1000) && !a.post(T("/"), "body", 4));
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
		check(ranges::distance(r.responseviews()) > 0 &&
		    ranges::all_of(r.responseviews(), [&](const auto &h) {
			return r.response(h.first);
		    }));
	    }
	}
    };

    fetch("http", "local.test", "local.test");
#if defined(HAVE_IDN2) || defined(_WIN32)
    fetch("http", "b\xc3\xbc" "cher.example", "xn--bcher-kva.example");
#endif
    for (uint u = 0; u < 64; ++u)		// A-label over 63 octets
	longidn += "\xc3\xbc";
    fetch("http", longidn, "", EINVAL);
    pooltest<AsyncHTTPClient, HTTPClient>(ht, cfg, bound, 8);
    cfg.set(T("tls.enable"), true, HTTPServerSocket::section());
    cfg.set(T("tls.verify"), false, HTTPServerSocket::section());
    cfg.set(T("tls.sshkey"), false, HTTPServerSocket::section());
    if (TLSContext::client().init(cfg, HTTPServerSocket::section(), err) &&
	HTTPTLSServer::tlsctx.init(cfg, HTTPServerSocket::section(), err)) {
	fetch("https", "local.test", "local.test");
	cfg.set(T("tls.enable"), true, T("pool"));
	pooltest<AsyncHTTPTLSClient, HTTPTLSClient>(ht, cfg, bound, 4);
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
    Sockaddr sa;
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
    if (server && !ht.listen(sa)) {
	ht.stop();
	return 1;
    }
    if (client) {
	dlogi(Log::mod(T("http")), Log::cmd(T("httptest")), Log::kv(T("addr"),
	    sa.str()), Log::kv(T("data"), path));
	dlog.flush();
	if (sa.host() == T("*"))
	    sa.host(T("localhost"));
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
