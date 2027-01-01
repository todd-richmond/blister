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

#ifndef HTTPClient_h
#define HTTPClient_h

#include <deque>
#include <ranges>
#include <unordered_map>
#include <vector>
#include "Dispatch.h"
#include "Prometheus.h"
#include "Resolver.h"
#include "Timing.h"

#ifdef _WIN32
struct msghdr;
#endif

class BLISTER URL {
public:
    explicit URL(const tchar *url = nullptr) { set(url); }

    friend auto operator <=>(const URL &a, const URL &b) = default;

    const tstring &host(void) const { return hoststr; }
    const tstring &pass(void) const { return passstr; }
    const tstring &prot(void) const { return protstr; }
    ushort port(void) const { return portnum; }
    const tstring &user(void) const { return userstr; }
    // without user and pass
    tstring fullpath(void) const;
    // path and query are stored escaped
    tstring path(void) const {
	tstring s(rpath);

	unescape(s, false);
	return s;
    }
    tstring query(void) const {
	tstring s(rquery);

	unescape(s);
	return s;
    }
    const tstring &rawpath(void) const { return rpath; }
    const tstring &rawquery(void) const { return rquery; }
    constexpr tstring relpath(void) const {
	return rquery.empty() ? rpath : rpath + T("?") + rquery;
    }
    bool set(const tchar *url);
    // percent-encode all but RFC 3986 unreserved and safe characters
    static tstring escape(tstring_view str, tstring_view safe = {});
    // in place decode returning the new length
    static size_t unescape(tchar *str, bool plus = true);
#ifdef UNICODE
    static size_t unescape(char *str, bool plus = true);
#endif
    static void unescape(tstring &str, bool plus = true);

private:
    tstring hoststr, passstr, protstr, rpath = T("/"), rquery, userstr;
    ushort portnum = 80;

    template<class C> static size_t decode(C *str, bool plus);
};

/*
 * HTTP forward proxy dialed in place of the origin: plain http requests are
 * sent in absolute form and TLS ones through a CONNECT tunnel. For TCP origins
 * only
 */
class BLISTER HTTPProxy {
public:
    // null unless url is http with a resolvable host; Basic user:pass
    // credentials, from url when user is empty, unless that is empty too
    static shared_ptr<const HTTPProxy> make(const URL &url, tstring_view user =
	{}, tstring_view pass = {});

    Sockaddr addr;
    string auth;			// Proxy-Authorization value
};

// response headers in one reused buffer: too few to need hashing
class DLL_LOCAL HTTPHeaders {
public:
    void add(string_view hdr);
    // views into the buffer, valid until the next request
    auto all(void) const {
	return hdrs | views::transform([this](const Hdr &h) {
	    return pair<tstring_view, tstring_view>(
		{ buf.data() + h.name, h.val - h.name },
		{ buf.data() + h.val, h.vlen });
	});
    }
    void clear(void) {
	buf.clear();
	hdrs.clear();
    }
    const tchar *find(tstring_view name) const {
	for (const auto &h : hdrs) {
	    if (stringieq(tstring_view(buf.data() + h.name, h.val - h.name), name))
		return buf.data() + h.val;
	}
	return nullptr;
    }

private:
    friend class HTTPResponse;

    struct Hdr {
	uint name, val, vlen;
    };

    static void tappend(tstring &s, string_view sv);

    tstring buf;
    vector<Hdr> hdrs;
};

template<class S>
class HTTPParser;

// request headers and response state shared by the blocking and async clients
class BLISTER HTTPResponse: nocopy {
public:
    const char *data(void) const { return result ? result : ""; }
    int err(void) const { return sockerr; }
    tstring errstr(void) const {
	return sockerr == EOF ? T("socket EOF") : tstring(tstrerror(sockerr));
    }
    ulong size(void) const { return sz; }
    uint status(void) const { return sts; }
    const tchar *response(tstring_view name) const {
	return reshdrs.find(name);
    }
    // borrowed until the next request or reset
    auto responses(void) const { return reshdrs.all(); }

    // a control character in hdr or val fails the next request with EINVAL
    template<typename C>
    void header(tstring_view hdr, const C &val) {
	writeheader(hstrm, hdrbad, hdr, val);
    }
    void headers(tstring_view hdrs) { hstrm << hdrs; }

protected:
    HTTPResponse() = default;
    ~HTTPResponse() { free(result); }

    static constexpr ulong Unknown = ~0UL;

    struct Method {
	bool head = false, idem = false;
	bool length = false;		// Content-Length even when empty
    };

    // EINVAL on header injection; consumes hstrm and small bodies (datasz 0)
    bool buildreq(string &out, tstring_view op, const tchar *path,
	string_view host, bool keep, bool length, const void *data,
	ulong &datasz);
    // host:port of a CONNECT target
    static string authority(const tstring &host, uint port);
    static string authority(const Sockaddr &sa);
    static Method classify(tstring_view op);
    static string connectreq(string_view authority, const HTTPProxy &p);
    static string hosthdr(const Sockaddr &sa);
    static string hosthdr(const tstring &name, const URL &url);
    // A-label for DNS, Host and SNI; empty if invalid
    static tstring hostname(const URL &url);
    // server_address label: requested DNS name, else the IP
    static string metrichost(const Sockaddr &sa);
    // http://host/path in abs, or "*", for a request through proxy p
    const tchar *proxypath(tstring &abs, const HTTPProxy &p, string_view host,
	const tchar *path);
    static void timingkey(tstring &out, string_view verb, tstring_view id);

    // result capacity for need bytes + NUL: exact when the length is known
    ulong capfor(ulong need, bool exact) const;
    // keeps a small buffer for the next response
    void reset(void);
    bool resize(ulong newcap);

    tbufferstream hstrm;
    bool hdrbad = false;
    char *result = nullptr;
    HTTPHeaders reshdrs;
    int sockerr = 0;
    ulong cap = 0, sz = 0;
    uint sts = 0;

private:
    friend class AsyncHTTPClient;
    friend class ClientPool;
    template<class C>
    friend class HTTPClientPool;
    template<class S>
    friend class HTTPParser;

    enum class Body: uchar { Bad, Big, None, Length, Chunked, Eof };

    static Body framing(const HTTPHeaders &hdrs, uint sts, bool head,
	bool http11, bool &keep, ulong &len);
    static bool hashost(tstring_view hdrs);
    static bool parsestatus(string_view str, uint &code, bool &http11);
    template<typename V>
    static void writeheader(tbufferstream &out, bool &bad, tstring_view hdr,
	const V &val) {
	const auto start = out.size();

	out.writev(hdr, T(": "), val);
	bad |= ranges::any_of(tstring_view(out.str() + start, (size_t)(
	    out.size() - start)), [](tchar c) {
	    return ((tuchar)c < ' ' && c != '\t') || c == 0x7f;
	});
	out.write(T("\r\n"));
    }
};

/*
 * Incremental HTTP/1.x response parser over a buffered socket. S is Socket or
 * a DispatchSocket: the latter can return Wait. One response is in flight per
 * connection so its state lives here and not in the request
 */
template<class S>
class DLL_LOCAL HTTPParser: nocopy {
public:
    enum class Step: uchar { Done, Wait, Proto, Sock };

    explicit HTTPParser(S &s): sb(s, 3L * 1460), sock(s) {}

    faststreambuf<S> &buf(void) { return sb; }
    bool buffered(void) const { return !sb.avail().empty(); }
    int err(void) const { return ecode; }
    bool keep(void) const { return reuse; }

    // grow(newcap) allocates r.result and returns Done, Wait or Proto
    template<class G>
    Step advance(HTTPResponse &r, bool head, G grow);
    // 1 data buffered, 0 would block, -1 error
    int fill(void);
    void reset(void);
    // a poll event may have added data to a drained socket
    void wake(void) { idle = false; }

private:
    enum Phase: uchar {
	Status, Headers, Length, Eof, ChunkSize, ChunkData, ChunkEnd, Trailers,
	Complete
    };

    bool emptied(void) const {
	if constexpr (requires { sock.drained(); })
	    return sock.drained();
	return false;
    }
    Step fail(int e) {
	ecode = e;
	return Step::Proto;
    }
    Step nextline(string_view &line);
    template<class G>
    Step reserve(const HTTPResponse &r, ulong need, G &grow);
    Step sockfail(void) {
	ecode = sock.err();
	return Step::Sock;
    }
    long take(HTTPResponse &r, ulong want);
    void start(Phase p, size_t limit) {
	phase = p;
	left = limit;
    }

    int ecode = 0;
    bool http11 = false, idle = false, partial = false, reuse = false;
    size_t left = 0;
    string line;
    Phase phase = Status;
    ulong remain = 0;
    faststreambuf<S> sb;
    S &sock;
};

class BLISTER HTTPClient: public HTTPResponse {
public:
    virtual ~HTTPClient();

    friend tostream &operator <<(tostream &os, const HTTPClient &hc) {
	os << hc.sts << '\n';
	for (const auto [key, value] : hc.responses())
	    os << key << ": " << value << '\n';
	os << astringtotstring(string_view(hc.data(), hc.sz)) << '\n';
	return os;
    }

    const Sockaddr &address(void) const { return addr; }
    const Socket &socket(void) const { return sock; }
    bool keepalive(void) const { return ka; }
    uint rtimeout(void) const { return rto; }
    uint wtimeout(void) const { return wto; }

    bool close(void);
    bool connect(const Sockaddr &sa, bool keepalive = true, uint timeout =
	SOCK_INFINITE) {
	https = false;
	return dial(sa, keepalive, timeout);
    }
    // takes over the caller's fd: close() and failed requests close it
    bool connect(Socket &s, bool keepalive = true);
    bool connect(const tchar *host, ushort port = 80, bool keepalive = true,
	uint timeout = SOCK_INFINITE) {
	return connect(Sockaddr(host, port), keepalive, timeout);
    }
    // Host and TLS from url; an https url needs TLS (EPROTONOSUPPORT)
    bool connect(const URL &url, bool keepalive = true, uint timeout =
	SOCK_INFINITE);
    bool del(const tchar *path) { return send(T("DELETE"), path); }
    bool get(const tchar *path) { return send(T("GET"), path); }
    bool head(const tchar *path) { return send(T("HEAD"), path); }
    // http_client_* series labeled server_address and server_port
    void metrics(PrometheusWriter &w) const;
    bool options(const tchar *path) { return send(T("OPTIONS"), path); }
    bool patch(const tchar *path, const void *data, ulong len,
	const msghdr *msgh = nullptr) {
	return send(T("PATCH"), path, data, len, msgh);
    }
    bool post(const tchar *path, const void *data, ulong len,
	const msghdr *msgh = nullptr) {
	return send(T("POST"), path, data, len, msgh);
    }
    // for later connects; null dials the origin
    void proxy(shared_ptr<const HTTPProxy> p) { prox = std::move(p); }
    bool put(const tchar *path, const void *data, ulong len,
	const msghdr *msgh = nullptr) {
	return send(T("PUT"), path, data, len, msgh);
    }
    bool send(tstring_view op, const tchar *path, const void *data = nullptr,
	ulong datasz = 0, const msghdr *msgh = nullptr);
    // record requests in s instead of this client's metrics()
    void stats(PrometheusHTTPStats &s) { sink = &s; }
    void timeout(uint r, uint w = SOCK_INFINITE) {
	sock.rtimeout(rto = r);
	sock.wtimeout(wto = w);
    }
    // dtiming keys http::connect(id), http::retry(id), http::wait(id) for
    // pools and http::<verb>(id); without "(id)" when unset
    void timing(tstring_view id) {
	tid = id;
	timingkey(ckey, "connect", tid);
	timingkey(rkey, "retry", tid);
	timingkey(wkey, "wait", tid);
    }
    /*
     * chunked request body of unknown length: sendbegin(), sendchunk()s,
     * sendend() (true if a response arrived). If the server replies early
     * sendchunk() fails with err() 0 and that response
     */
    bool sendbegin(tstring_view op, const tchar *path);
    bool sendchunk(const void *data, ulong len) {
	iovec iov;

	iov.iov_base = (char *)data;		// NOSONAR
	iov.iov_len = (iovlen_t)len;
	return sendchunk(&iov, 1);
    }
    bool sendchunk(const iovec *iov, int cnt);
    bool sendend(void);

protected:
    Sockaddr addr;
    uint cto = SOCK_INFINITE;
    string hostval;
    bool https = false;			// connected by an https URL
    bool ka = true;
    shared_ptr<const HTTPProxy> prox;
    string req;
    uint rto = 90 * 1000;
    Socket sock;
    HTTPParser<Socket> parser { sock };
    bool streaming = false;
    uint wto = 60 * 1000;

    // plain http through a proxy is sent in absolute form
    bool absolute(void) const {
	return prox && !shared && !wantstls() && !sock.layer();
    }
    // after each connect, such as to start TLS
    virtual bool onconnect(void) { return true; }
    bool proxied(void) const { return prox && !shared; }
    // socket options and an empty parser for a new connection
    void setup(void);
    // CONNECT to the origin through the proxy before TLS
    bool tunnel(void);
    // connects with TLS
    virtual bool wantstls(void) const { return false; }

private:
    using Step = HTTPParser<Socket>::Step;

    friend class ClientPool;

    // connect() keeping https for reconnects
    bool dial(const Sockaddr &sa, bool keepalive, uint timeout);
    Step receive(bool head, bool &keep);
    void sendfail(void);
    void setpeer(const Sockaddr &sa);
    // begin: after any connect, for dtiming; start: for metrics
    void timed(timing_t begin, timing_t start, ullong reqsz);
    bool transmit(string_view hdr, const void *data, ulong datasz,
	size_t &off);

    tstring ckey = T("http::connect");
    PrometheusHTTPStats own;
    tstring rkey = T("http::retry");
    bool shared = false;
    PrometheusHTTPStats *sink = &own;
    tstring tid, vkey, wkey = T("http::wait");
    ulong vsent = 0;
    timing_t vstart = 0;
};

/*
 * Pipelines requests over one keep-alive connection. Must outlive its
 * Requests, which cannot be destroyed in flight
 */
class BLISTER AsyncHTTPClient: nocopy {
public:
    // NOLINTNEXTLINE(misc-multiple-inheritance)
    class BLISTER Request: public DispatchObj, public HTTPResponse {
    public:
	explicit Request(Dispatcher &d): DispatchObj(d) {}
	explicit Request(DispatchObj &parent): DispatchObj(child, parent) {}

	void del(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path) {
	    send(cb, c, T("DELETE"), path);
	}
	void get(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path) {
	    send(cb, c, T("GET"), path);
	}
	void head(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path) {
	    send(cb, c, T("HEAD"), path);
	}
	void options(DispatchCallback cb, AsyncHTTPClient &c, const tchar
	    *path) {
	    send(cb, c, T("OPTIONS"), path);
	}
	void patch(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path,
	    const void *data, ulong len) {
	    send(cb, c, T("PATCH"), path, data, len);
	}
	void post(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path,
	    const void *data, ulong len) {
	    send(cb, c, T("POST"), path, data, len);
	}
	void put(DispatchCallback cb, AsyncHTTPClient &c, const tchar *path,
	    const void *data, ulong len) {
	    send(cb, c, T("PUT"), path, data, len);
	}
	// NOLINTNEXTLINE(bugprone-derived-method-shadowing-base-method)
	virtual void reset(void) { HTTPResponse::reset(); }
	// data must remain valid until the callback is called
	void send(DispatchCallback cb, AsyncHTTPClient &client, tstring_view op,
	    const tchar *path, const void *data = nullptr, ulong datasz = 0);
	void set_logprefix(const tchar *prefix) { logprefix = prefix; }

    protected:
	// realloc result to newcap keeping sz bytes, then cb
	virtual void result_grow(DispatchCallback cb, ulong newcap);

	ulong bodyprogress(void) const {
	    const size_t headersz = req.size() -
		(bodysz == Unknown ? 0 : bodysz - datasz);

	    return written - (ulong)min<size_t>(written, headersz);
	}
	// failed before connecting, so nothing was sent
	bool dialfailed(void) const { return dialfail; }
	bool prepare(DispatchCallback cb, AsyncHTTPClient &client,
	    tstring_view op, const tchar *path, const void *data, ulong datasz);
	void queue(void) { client->submit(*this); }
	bool replayable(void) const { return idem || (!written && !uncertain); }
	ulong unsent(void) const {
	    return (ulong)req.size() + datasz - written;
	}
	// true if resubmitted to a client instead of completing
	virtual bool resend(void) { return false; }

	tstring logprefix;

    private:
	friend class AsyncHTTPClient;

	uchar attempts = 0;
	ulong bodysz = 0;
	DispatchCallback caller;
	AsyncHTTPClient *client = nullptr;
	const void *datap = nullptr;
	ulong datasz = 0;
	bool dialfail = false, headreq = false, idem = true;
	uint gen = 0;			// per prepare(), for abort()
	Request *qnext = nullptr;
	timing_t queued = 0;
	string req;
	ullong sentbody = 0;
	timing_t start = 0;
	bool uncertain = false;
	ulong written = 0;
    };

    // on a parent shares its group; parent callbacks must not delete the client
    AsyncHTTPClient(Dispatcher &d, const Sockaddr &sa):
	AsyncHTTPClient(new IOSocket(d, *this), sa) {}
    AsyncHTTPClient(DispatchObj &parent, const Sockaddr &sa):
	AsyncHTTPClient(new IOSocket(parent, *this), sa) {}
    // resolves url's host for every connection; address() is only valid in
    // the group's callbacks. TLS needs AsyncHTTPTLSClient
    AsyncHTTPClient(Dispatcher &d, Resolver &r, const URL &url):
	AsyncHTTPClient(new IOSocket(d, *this), r, url) {}
    AsyncHTTPClient(DispatchObj &parent, Resolver &r, const URL &url):
	AsyncHTTPClient(new IOSocket(parent, *this), r, url) {}
    virtual ~AsyncHTTPClient() {
	dns.reset();
	intake.DispatchObj::erase();
	sock.erase();
    }

    // fail r with ETIMEDOUT if still queued or in flight, dropping its
    // connection once written; a no-op once r has completed
    void abort(Request &r);
    const Sockaddr &address(void) const { return addr; }
    // http_client_* series labeled server_address and server_port
    void metrics(PrometheusWriter &w) const;
    uint numPending(void) const { return pending - 1; }
    // for later connects; null dials the origin. Requests sent as the proxy
    // changes can fail and be retried
    void proxy(shared_ptr<const HTTPProxy> p) {
	scoped_lock lk(pxlck);

	prox = std::move(p);
    }
    // record requests in s instead of this client's metrics(); not after the
    // first request
    void stats(PrometheusHTTPStats &s) { sink = &s; }
    void timeout(uint connect, uint io) { cto = connect; rto = io; }
    // dtiming keys http::connect(id), http::retry(id), http::wait(id) until
    // sent and http::<verb>(id); without "(id)" when unset. Not after the
    // first request
    void timing(tstring_view id) {
	tid = id;
	Request::timingkey(ckey, "connect", tid);
	Request::timingkey(rkey, "retry", tid);
	Request::timingkey(wkey, "wait", tid);
    }

    // pending counts requests + owner; self deletes once idle after release()
    void acquire(void) { pending++; }
    void release(void) {
	if (!--pending) {
	    intake.detach();	// a stopping dispatcher erase()s it instead
	    intake.ready(Intake::drain);
	}
    }

protected:
    // install a layer such as TLS on each new connection before its handshake
    virtual bool onconnect(Socket &s) { (void)s; return true; }
    // connects with TLS
    virtual bool wantstls(void) const { return false; }

    Sockaddr addr;

private:
    template<class C>
    friend class AsyncHTTPClientPool;

    // Reserve an idle client, otherwise return its outstanding request count.
    uint reserveIdle(void) {
	uint n = pending.load(memory_order_relaxed);

	if (n == 1)
	    pending.compare_exchange_strong(n, 2);
	return n - 1;
    }

    // CONNECT response
    class Reply: public HTTPResponse {
    public:
	bool grow(ulong newcap) { return resize(newcap); }
    };

    class IOSocket: public DispatchClientSocket {
    public:
	IOSocket(Dispatcher &d, AsyncHTTPClient &c): DispatchClientSocket(d),
	    client(c) {}
	IOSocket(DispatchObj &parent, AsyncHTTPClient &c):
	    DispatchClientSocket(parent), client(c) {}

	DSP_DECLARE(IOSocket, ongrown) { client.grown(); }
	DSP_DECLARE(IOSocket, onio) {
	    client.inio = true;
	    client.io();
	    client.inio = false;
	}
	DSP_DECLARE(IOSocket, onshake) { client.shake(); }

    protected:
	void onConnect(void) override { client.connected(); }

    private:
	AsyncHTTPClient &client;
    };

    // relays requests from any thread into the client's group
    class Intake: public DispatchObj {
    public:
	Intake(DispatchObj &parent, AsyncHTTPClient &c):
	    DispatchObj(child, parent), client(c) {}

	DSP_DECLARE(Intake, aborted) { client.aborted(); }
	DSP_DECLARE(Intake, drain) { client.drain(); }
	DSP_DECLARE(Intake, resolved) { client.resolved(); }

	void erase(void) override { delete &client; }

    private:
	AsyncHTTPClient &client;
    };

    friend class ClientPool;

    AsyncHTTPClient(IOSocket *s, const Sockaddr &sa);
    AsyncHTTPClient(IOSocket *s, Resolver &r, const URL &url);

    // Retry: resend requests sent once, Resend: resend all unanswered
    enum class Down { Fail, Retry, Resend };
    enum class Flow { Ok, Wait, Stop };
    enum State: uchar { Closed, Connecting, Open };
    using Step = HTTPParser<IOSocket>::Step;

    // the proxy if plain http is sent through it in absolute form
    shared_ptr<const HTTPProxy> absolute(void) const {
	return wantstls() ? nullptr : proxyptr();
    }
    shared_ptr<const HTTPProxy> proxyptr(void) const {
	scoped_lock lk(pxlck);

	return prox;
    }
    void aborted(void);
    Flow bad(int err);
    Flow finish(Request &r);
    Flow readall(void);
    Flow writeall(void);
    Step reserve(Request &r, ulong newcap);
    // noresend skips the request's resend()
    void complete(Request &r, int err, timing_t now = Timing::now(), bool
	noresend = false);
    void connect(void);
    void connected(void);
    // why defaults to e's text
    void dialfail(const tchar *cmd, int e, const tstring &why = {});
    void down(int err, Down how);
    void drain(void);
    void enqueue(Request &r);
    void grown(void);
    // moves submitted requests to wq; true if any
    bool intake_all(void);
    void io(bool event = true);
    void opened(void);
    void resolved(void);
    void shake(void);
    size_t sent(Request &r, size_t n);
    void submit(Request &r);
    void tunnel(void);
    void tunneled(void);
    // TLS if wanted, then requests
    void upgrade(void);

    vector<pair<Request *, uint>> aborts;	// request, gen; under ablck
    SpinLock ablck;
    const tstring name;
    const string host;
    tstring ckey = T("http::connect");
    timing_t cstart = 0;
    atomic<uint> cto = 30 * 1000;
    unique_ptr<Resolver::Addr> dns;
    size_t dialed = 0;
    bool growing = false, inreserve = false;
    bool inio = false;			// replies may run idle callers now
    atomic<Request *> inbox = nullptr;	// lock free LIFO, reversed by drain
    atomic<const DispatchObj *> incaller = nullptr;
    Intake &intake;
    atomic<const Thread *> inthread = nullptr;
    PrometheusHTTPStats own;
    HTTPParser<IOSocket> parser;
    atomic<uint> pending = 1;
    ushort port = 0;
    shared_ptr<const HTTPProxy> prox;
    mutable Lock pxlck;
    unique_ptr<Reply> reply;
    tstring rkey = T("http::retry");
    deque<Request *> rq;
    atomic<uint> rto = 90 * 1000;
    PrometheusHTTPStats *sink = &own;
    IOSocket &sock;
    atomic<State> state = Closed;
    tstring tid, vkey, wkey = T("http::wait");
    bool tunneling = false;		// CONNECT sent, awaiting the reply
    shared_ptr<const HTTPProxy> via;	// proxy of the current connection
    deque<Request *> wq;
};

// true if a comma separated header token list contains token (case-insensitive)
template<typename A, typename B>
bool hastoken(const A &l, const B &t) {
    auto list = strview(l);
    const auto token = strview(t);

    while (!list.empty()) {
	size_t pos = list.find(',');
	const auto v = trim(list.substr(0, pos));

	list = pos == list.npos ? decltype(list)() : list.substr(pos + 1);
	if (stringieq(v, token))
	    return true;
    }
    return false;
}

extern BLISTER time_t parse_date(const tchar *hdr, int adjhr = 0,
    int adjmin = 0);

#endif // HTTPClient_h
