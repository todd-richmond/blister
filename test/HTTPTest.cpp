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

static char *dbuf;
static uint dsz;
static bool tls;
static atomic<uint> active;

class HTTPTest: public Dispatcher {
public:
    using Dispatcher::Dispatcher;

    // POST a string to the server and verify that it is echoed back
    class AsyncClient: public DispatchTimer {
    public:
	AsyncClient(HTTPTest &ht, const Sockaddr &sa, ulong t, ulong n):
	    DispatchTimer(ht), client(*this, sa), nap(n), req(*this) {
	    client.timeout((uint)t, (uint)t);
	    client.configure(ht.config(), HTTPServerSocket::section());
	    active++;
	}
	~AsyncClient() override { active--; }

	void start(ulong msec) { timeout(go, msec); }

    private:
	timing_t begin = 0;
	AsyncHTTPTLSClient client;
	ulong nap;
	AsyncHTTPClient::Request req;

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

    void connect(const Sockaddr &sa, uint count, ulong delay, ulong tmt,
	ulong nap);
    bool listen(const Sockaddr &sa, Sockaddr *bound = nullptr);
};

// blocking HTTPClient on its own thread
class SyncClient: public Thread {
public:
    SyncClient(const Config &c, const Sockaddr &a, ulong t, ulong n, ulong s):
	cfg(c), nap(n), sa(a), stagger(s), tmt(t) {}

protected:
    int onStart(void) override;

private:
    const Config &cfg;
    ulong nap;
    const Sockaddr &sa;
    ulong stagger, tmt;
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
    dtiming.add(T("post"), usec);
}

static void bad(const tstring &why) {
    stats.error();
    dtiming.add(T("error"), 0);
    dloge(T("client post="), why);
}

void HTTPTest::AsyncClient::done(void) {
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

void HTTPTest::AsyncClient::go(void) {
    if (loop_exit()) {
	erase();
	return;
    }
    begin = Timing::now();
    req.send({ *this, done }, client, T("POST"), URI, dbuf, dsz);
}

int SyncClient::onStart(void) {
    HTTPTLSClient hc;

    hc.configure(cfg, HTTPServerSocket::section());
    msleep(stagger);
    hc.timeout((uint)tmt, (uint)tmt);
    while (!loop_exit()) {
	timing_t begin = Timing::now();

	if (hc.connect(sa, true, (uint)tmt) && hc.post(URI, dbuf, dsz)) {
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
	hc.close();
	msleep(max(nap, (ulong)RETRY));
    }
    return 0;
}

void HTTPTest::connect(const Sockaddr &sa, uint count, ulong delay, ulong tmt,
    ulong nap) {
    for (uint u = 0; u < count; u++) {
	AsyncClient *ac = new AsyncClient(*this, sa, tmt, nap);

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
	    if (!e)
		check(r.status() == 200 &&
		    string_view(r.data(), r.size()) == host);
	}
    };

    fetch("http", "local.test", "local.test");
#if defined(HAVE_IDN2) || defined(_WIN32)
    fetch("http", "b\xc3\xbc" "cher.example", "xn--bcher-kva.example");
#endif
    for (uint u = 0; u < 64; ++u)		// A-label over 63 octets
	longidn += "\xc3\xbc";
    fetch("http", longidn, "", EINVAL);
    cfg.set(T("tls.enable"), true, HTTPServerSocket::section());
    cfg.set(T("tls.verify"), false, HTTPServerSocket::section());
    cfg.set(T("tls.sshkey"), false, HTTPServerSocket::section());
    if (TLSContext::client().init(cfg, HTTPServerSocket::section(), err) &&
	HTTPTLSServer::tlsctx.init(cfg, HTTPServerSocket::section(), err))
	fetch("https", "local.test", "local.test");
    kept.clear();
    ht.stop();
    (void)tunlink(hosts.c_str());
    if (!fails)
	tcout << T("httptest: ok") << endl;
    return fails != 0;
}

int tmain(int argc, const tchar * const argv[]) {
    bool client = true, server = true, sync = false;
    ulong delay = 0, tmt = TIMEOUT, nap = 0;
    TestSocketPath endpoint;
    Config config;
    HTTPTest ht(config);
    const tchar *host = nullptr;
    int i;
    const tchar *path = T("echo this short test string as quickly as possible");
    Sockaddr sa;
    uint sockets = 20, threads = 20;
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
		T("\t[-b]\t\tblocking HTTPClient threads, not ")
		T("AsyncHTTPClient\n")
		T("\t[-c]\n")
		T("\t[-d delay]\n")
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
    if ((dbuf = loaddata(T("httptest"), path, dsz)) == nullptr)
	return 1;
    if (!endpoint.set(T("httptest"), host, T("unix:./http.sock"), client && server))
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
	if (sync) {
	    for (uint u = 0; u < sockets; u++) {
		syncs.push_back(make_unique<SyncClient>(config, sa, tmt, nap,
		    stagger(u, sockets, delay, nap)));
		if (!syncs.back()->start()) {
		    tcerr << T("httptest: unable to start thread") << endl;
		    qflag = true;
		    break;
		}
	    }
	} else {
	    ht.connect(sa, sockets, delay, tmt, nap);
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
