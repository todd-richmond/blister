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
#include <random>
#include <source_location>
#include "Config.h"
#include "Dispatch.h"
#include "HTTPServer.h"
#include "Resolver.h"
#include "TestUtil.h"
#include "Timing.h"

static int fails;

static void expect(bool ok,
    source_location loc = source_location::current()) {
    if (!ok) {
	++fails;
	tcerr << T("dnstest:") << loc.line() << T(": check failed") << endl;
    }
}

static uint be16(const uchar *p) { return (uint)(p[0] << 8 | p[1]); }

static void put16(vector<uchar> &v, uint x) {
    v.push_back((uchar)(x >> 8));
    v.push_back((uchar)x);
}

static void put32(vector<uchar> &v, uint x) {
    put16(v, x >> 16);
    put16(v, x & 0xffff);
}

static void put_name(vector<uchar> &v, string_view name) {
    for (size_t b = 0; b < name.size();) {
	const size_t e = min(name.find('.', b), name.size());

	v.push_back((uchar)(e - b));
	v.insert(v.end(), name.begin() + (ptrdiff_t)b, name.begin() +
	    (ptrdiff_t)e);
	b = e + 1;
    }
    v.push_back(0);
}

// resource record owned by the question name or by owner
static void rr(vector<uchar> &v, uint type, uint ttl, const vector<uchar> &rd,
    string_view owner = {}) {
    if (owner.empty()) {
	v.push_back(0xc0);
	v.push_back(0x0c);
    } else {
	put_name(v, owner);
    }
    put16(v, type);
    put16(v, 1);
    put32(v, ttl);
    put16(v, (uint)rd.size());
    v.insert(v.end(), rd.begin(), rd.end());
}

static void soa(vector<uchar> &v, uint ttl, uint minimum) {
    vector<uchar> rd;

    put_name(rd, "ns.test");
    put_name(rd, "host.test");
    for (uint u : {1U, 3600U, 600U, 86400U, minimum})
	put32(rd, u);
    rr(v, 6, ttl, rd);
}

// scripted nameserver on one loopback port for both UDP and TCP
class FakeDNS {
public:
    struct Seen {
	string name;
	uint optsize;
	ushort id, type;
	bool opt, tcp, upper;
    };

    explicit FakeDNS(Dispatcher &d): dsp(d) {}

    void configure(uint addrs, uint sockets, bool logq) {
	logging = logq;
	naddrs = addrs;
	udpsockets = sockets;
    }
    void refuse(void) { refusing = true; }
    uint count(const string &name, bool tcp, ushort type = 0) {
	const Locker lkr(mtx);
	uint n = 0;

	for (const Seen &s : log)
	    if (s.name == name && s.tcp == tcp && (!type || s.type == type))
		++n;
	return n;
    }
    ushort port(void) const { return portno; }
    uint queries(void) const { return nq; }
    vector<Seen> seen(void) {
	const Locker lkr(mtx);

	return log;
    }
    bool start(const tchar *host = T("127.0.0.1"), ushort port = 0);
    uint truncs(void) const { return ntc; }

private:
    class TCPListen: public DispatchListenSocket {
    public:
	explicit TCPListen(FakeDNS &f): DispatchListenSocket(f.dsp), srv(f) {}

    protected:
	void onAccept(Socket &sock) override;

    private:
	FakeDNS &srv;
    };

    class TCPSock final: public DispatchServerSocket {
    public:
	TCPSock(FakeDNS &f, const Socket &s): DispatchServerSocket(f.dsp, s),
	    srv(f) {}

	void start(void) override;

    private:
	bool flush(void);

	DSP_DECLARE(TCPSock, onReadable);

	vector<uchar> in, out;
	uint got = 0, sent = 0;
	FakeDNS &srv;
    };

    class UDPSock final: public DispatchIOSocket {
    public:
	explicit UDPSock(FakeDNS &f): DispatchIOSocket(f.dsp, SOCK_DGRAM),
	    srv(f) {}

	bool start(const Sockaddr &sa);

    private:
	DSP_DECLARE(UDPSock, onReadable);

	FakeDNS &srv;
    };

    struct Query {
	string name;
	uint optsize = 0, qend = 0;
	ushort id = 0, type = 0;
	bool opt = false, upper = false;
    };

    bool handle(const uchar *p, uint n, bool tcp, vector<vector<uchar>> &out);
    void tcpconn(Socket &c);
    void tcploop(void);
    void udploop(void);
    static void corrupt(vector<uchar> &v, uint qend, uint seed);
    static bool parse(const uchar *p, uint n, Query &q);
    static vector<uchar> build(const uchar *req, const Query &q, uint rcode,
	bool tc, const vector<uchar> &an, uint ancount, const vector<uchar> &ns,
	uint nscount);

    uint drops = 0;
    Dispatcher &dsp;
    vector<Seen> log;
    bool logging = true;
    TCPListen lsn{*this};
    Lock mtx;
    uint naddrs = 1;
    atomic<uint> nq = 0, ntc = 0;
    ushort portno = 0;
    bool refusing = false;
    uint udpsockets = 4;
    vector<unique_ptr<UDPSock>> udps;
};

bool FakeDNS::start(const tchar *host, ushort port) {
    Sockaddr sa(host, port, Sockaddr::TCP);
    uint n = 1;

    if (!lsn.listen(sa, false) || !lsn.sockname(sa))
	return false;
    portno = sa.port();
    sa = Sockaddr(host, portno, Sockaddr::UDP);
#ifdef SO_REUSEPORT
    n = udpsockets;
#endif
    for (uint u = 0; u < n; ++u) {
	udps.emplace_back(new UDPSock(*this));
	if (!udps.back()->start(sa))
	    return false;
    }
    return true;
}

bool FakeDNS::parse(const uchar *p, uint n, Query &q) {
    uint off = 12;

    if (n < 17)
	return false;
    q.id = (ushort)be16(p);
    while (off < n && p[off]) {
	const uint len = p[off];

	if (off + 1 + len > n)
	    return false;
	if (!q.name.empty())
	    q.name += '.';
	for (uint u = 1; u <= len; ++u) {	// 0x20 randomized
	    q.upper |= isupper(p[off + u]) != 0;
	    q.name += (char)tolower(p[off + u]);
	}
	off += len + 1;
    }
    if (off + 5 > n)
	return false;
    q.type = (ushort)be16(p + off + 1);
    q.qend = off + 5;
    q.opt = be16(p + 10) && n >= q.qend + 11 && !p[q.qend] && be16(p + q.qend +
	1) == 41;
    q.optsize = q.opt ? be16(p + q.qend + 3) : 0;
    return true;
}

vector<uchar> FakeDNS::build(const uchar *req, const Query &q, uint rcode,
    bool tc, const vector<uchar> &an, uint ancount, const vector<uchar> &ns,
    uint nscount) {
    vector<uchar> v(req, req + 2);

    v.push_back((uchar)(0x81 | (tc ? 0x02 : 0)));
    v.push_back((uchar)(0x80 | rcode));
    put16(v, 1);
    put16(v, ancount);
    put16(v, nscount);
    put16(v, 0);
    v.insert(v.end(), req + 12, req + q.qend);
    v.insert(v.end(), an.begin(), an.end());
    v.insert(v.end(), ns.begin(), ns.end());
    return v;
}

// mutates bytes after the ID and question so the reply still matches its query
void FakeDNS::corrupt(vector<uchar> &v, uint qend, uint seed) {
    static constexpr uchar edge[] = {0, 1, 0x3f, 0x40, 0x80, 0xc0, 0xff};
    mt19937 gen(seed);
    const auto rng = [&gen] { return (uint)gen(); };
    const uint n = rng() % 6;

    for (uint u = 0; u < n; ++u) {
	const uint h = rng() % 7;			// keep QDCOUNT intact
	const uint at = rng() & 1 ? (h ? 5 + h : 3) : qend + rng() %
	    (uint)(v.size() - qend);

	v[at] = rng() & 1 ? edge[rng() % std::size(edge)] : (uchar)rng();
    }
    if (!(rng() & 7))
	v[2] ^= 2;
    if (!(rng() % 3))
	v.resize(qend + rng() % (v.size() - qend + 1));
}

bool FakeDNS::handle(const uchar *p, uint n, bool tcp,
    vector<vector<uchar>> &out) {
    Query q;
    vector<uchar> an, ns;
    uint rcode = 0, ancount = 0, nscount = 0;
    bool tc = false, drop = false, first = false;

    if (!parse(p, n, q))
	return false;
    ++nq;
    if (logging || q.name == "drop.test") {
	const Locker lkr(mtx);

	if (logging) {
	    log.emplace_back(q.name, q.optsize, q.id, q.type, q.opt, tcp,
		q.upper);
	    first = ranges::count(log, q.name, &Seen::name) == 1;
	}
	drop = q.name == "drop.test" && ++drops == 1;
    }
    const string &nm = q.name;
    const vector<uchar> v4{192, 0, 2, 1};
    vector<uchar> v6(16);
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[2] = 0x0d;
    v6[3] = 0xb8;
    v6[15] = 1;

    if (drop)
	return true;
    if (nm == "slow.test")
	this_thread::sleep_for(chrono::milliseconds(100));
    if (nm == "sf.dom.test" || (nm.starts_with("flip") && !first)) {
	rcode = 2;
    } else if (nm == "nx.test" || nm == "nxshort.test" ||
	(nm.ends_with(".dom.test") && nm != "x.dom.test")) {
	rcode = 3;
	soa(ns, nm == "nx.test" ? 30 : 1, nm == "nx.test" ? 10 : 1);
	nscount = 1;
    } else if (nm == "nodata.test") {
	soa(ns, 30, 10);
	nscount = 1;
    } else if (nm == "fail.test") {
	rcode = 2;
    } else if (nm == "tc.test" && !tcp) {
	tc = true;
    } else if ((nm == "formerr.test" || nm == "formerr2.test") && q.opt) {
	rcode = 1;
    } else if (nm == "cname.test") {
	vector<uchar> rd;

	put_name(rd, "a.test");
	rr(an, 5, 60, rd);
	ancount = 1;
    } else if (nm == "bigttl.test" || nm == "zerottl.test") {
	rr(an, 1, nm[0] == 'b' ? 0x80000000U : 0, v4);
	ancount = 1;
    } else if (nm == "chain.test" || nm == "owner.test") {
	vector<uchar> rd;

	put_name(rd, "a.test");
	if (nm[0] == 'c')
	    rr(an, 5, 60, rd);
	rr(an, 1, 60, {192, 0, 2, 3}, nm[0] == 'c' ? "a.test" : "x.test");
	ancount = nm[0] == 'c' ? 2 : 1;
    } else if (nm.starts_with("flip") || nm == "pre.test" ||
	nm == "once.test") {
	rr(an, 1, nm[0] == 'f' ? 1 : 2, v4);
	ancount = 1;
    } else if (q.type == 15 && (nm == "mx.test" || nm == "nullmx.test")) {
	using MXList = vector<pair<uint, string>>;

	for (const auto &[pref, host] : nm[0] == 'm' ?
	    MXList{{20, "b.test"}, {10, "a.test"}} : MXList{{0, ""}}) {
	    vector<uchar> rd;

	    put16(rd, pref);
	    put_name(rd, host);
	    rr(an, 15, 60, rd);
	    ++ancount;
	}
    } else if (q.type == 12) {
	vector<uchar> rd;

	if (nm == "1.2.0.192.in-addr.arpa" || nm.starts_with("1.0.0.0.")) {
	    put_name(rd, nm.ends_with(".in-addr.arpa") ? "ptr.test" :
		"ptr6.test");
	    rr(an, 12, 60, rd);
	    ancount = 1;
	}
    } else if (nm.ends_with(".corrupt.test")) {
	rr(an, 5, 60, {1, 'x', 0xc0, 0x0c});
	rr(an, 1, 60, v4);
	rr(an, 28, 60, v6);
	ancount = 3;
	soa(ns, 60, 30);
	nscount = 1;
    } else if (nm == "partial.test") {
	rr(an, 1, 60, v4);
	ancount = 2;
    } else if (nm.ends_with(".load.test")) {
	if (q.type == 1 || q.type == 28) {
	    for (uint i = 0; i < naddrs; ++i) {
		v6[15] = (uchar)(i + 1);
		rr(an, q.type, 60, q.type == 1 ? vector<uchar>{192, 0, 2,
		    (uchar)(i + 1)} : v6);
	    }
	    ancount = naddrs;
	}
    } else if (q.type == 1 || q.type == 28) {
	if (nm == "tc.test")
	    rr(an, 1, 60, {192, 0, 2, 7});
	else if (nm.ends_with(".dom.test"))
	    rr(an, 1, 60, {192, 0, 2, 5});
	else
	    rr(an, q.type, 60, q.type == 1 ? v4 : v6);
	ancount = 1;
    }
    if (refusing) {
	rcode = 5;
	an.clear();
	ancount = 0;
    }
    if (nm == "bad.test") {
	vector<uchar> req(p, p + n);

	out.push_back(build(p, q, rcode, tc, an, ancount, ns, nscount));
	out.back()[1] ^= 1;				// wrong id
	req[13] = 'x';
	out.push_back(build(req.data(), q, rcode, tc, an, ancount, ns,
	    nscount));					// wrong question
    }
    out.push_back(build(p, q, rcode, tc, an, ancount, ns, nscount));
    if (!tcp && ancount && out.back().size() > (q.opt ? max(q.optsize, 512U) :
	512U)) {
	out.back() = build(p, q, rcode, true, {}, 0, ns, nscount);
	++ntc;
    }
    if (nm.ends_with(".corrupt.test"))
	corrupt(out.back(), q.qend, (uint)strtoul(nm.c_str(), nullptr, 10) * 2 +
	    (tcp ? 1U : 0U));
    return true;
}

bool FakeDNS::UDPSock::start(const Sockaddr &sa) {
#ifdef SO_REUSEPORT
    if (!open(sa.family()) || !setsockopt(SOL_SOCKET, SO_REUSEPORT, true))
	return false;
#endif
    if (!bind(sa, false) || !blocking(false))
	return false;
    readable(onReadable);
    return true;
}

void FakeDNS::UDPSock::onReadable(void) {
    uchar buf[2048];
    int n;
    Sockaddr src;

    while ((n = read(buf, sizeof (buf), src)) > 0) {
	vector<vector<uchar>> out;

	if (srv.handle(buf, (uint)n, false, out))
	    for (const auto &r : out)
		(void)write(r.data(), (uint)r.size(), src);
    }
    readable(onReadable);
}

void FakeDNS::TCPListen::onAccept(Socket &sock) {
    TCPSock *c = new TCPSock(srv, sock);

    c->detach();
    c->start();
}

void FakeDNS::TCPSock::start(void) {
    in.resize(2 + 65535);
    nodelay(true);
    readable(onReadable);
}

// false once the connection is gone or waiting to write more
bool FakeDNS::TCPSock::flush(void) {
    int n = 1;

    while (sent < out.size() && (n = write(out.data() + sent, (uint)out.size() -
	sent)) > 0)
	sent += (uint)n;
    if (n < 0) {
	erase();
	return false;
    }
    if (sent < out.size()) {
	writeable(onReadable);
	return false;
    }
    out.clear();
    sent = 0;
    return true;
}

void FakeDNS::TCPSock::onReadable(void) {
    if (!flush())
	return;
    for (;;) {
	const int r = read(in.data() + got, (uint)in.size() - got);
	uint off = 0;

	if (!r)
	    break;
	if (r < 0) {
	    erase();
	    return;
	}
	got += (uint)r;
	// one write per read keeps pipelined replies in few segments
	while (got - off >= 2 && got - off >= 2 + be16(&in[off])) {
	    const uint len = be16(&in[off]);
	    vector<vector<uchar>> rs;

	    if (srv.handle(&in[(size_t)off + 2], len, true, rs)) {
		for (const auto &rr : rs) {
		    put16(out, (uint)rr.size());
		    out.insert(out.end(), rr.begin(), rr.end());
		}
	    }
	    off += 2 + len;
	}
	got -= off;
	memmove(in.data(), in.data() + off, got);
	if (!flush())
	    return;
	if (drained())
	    break;
    }
    readable(onReadable);
}

class Waiter: public DispatchObj {
public:
    explicit Waiter(Dispatcher &d): DispatchObj(d), cv(mtx) {}

    DSP_DECLARE(Waiter, done);

    bool wait(ulong msec = 5000) {
	const Locker lkr(mtx);

	while (!got)
	    if (!cv.wait(msec))
		return got;
	return true;
    }

private:
    Condvar cv;
    bool got = false;
    Lock mtx;
};

void Waiter::done(void) {
    const Locker lkr(mtx);

    got = true;
    cv.broadcast();
}

static Dispatcher *dsp;
static Resolver *res;

// callbacks touch an object after signalling, so keep them until shutdown
static deque<unique_ptr<DispatchObj>> kept;

template<class O, class... A>
static O &keep(A &&...args) {
    O *p = new O(std::forward<A>(args)...);

    kept.emplace_back(p);
    return *p;
}

static ResolverResponse ask(const char *name, DNSType type = DNSType::A,
    DNSMode mode = DNSMode::UDP, bool fallback = false, Resolver *r = res) {
    Waiter &w = keep<Waiter>(*dsp);
    Resolver::Request &dr = keep<Resolver::Request>(*r);
    ResolverResponse resp;

    dr.query({ w, Waiter::done }, &resp, mode, name, type, DNSClass::INTERNET,
	fallback);
    expect(w.wait());
    return resp;
}

static string a_ip(const ResolverResponse &r) {
    for (const auto &rr : r.answers()) {
	if (rr.type == DNSType::A && rr.rdata.size() == 4) {
	    char buf[16];

	    snprintf(buf, sizeof (buf), "%u.%u.%u.%u", rr.rdata[0],
		rr.rdata[1], rr.rdata[2], rr.rdata[3]);
	    return buf;
	}
    }
    return {};
}

static void test_domains(void) {
    const string ace(Resolver::domain_to_ace("b\xc3\xbc" "cher.example"));
    string longidn;

    expect(Resolver::domain_to_ace("EXAMPLE.Com") == "example.com");
    expect(Resolver::domain_to_ace("a.b.") == "a.b.");
    expect(Resolver::domain_to_ace("_dmarc.a.b") == "_dmarc.a.b");
    expect(Resolver::domain_to_ace("a..b").empty());
    expect(Resolver::domain_to_ace("").empty());
    expect(Resolver::domain_to_ace(string(64, 'a') + ".com").empty());
    expect(!Resolver::domain_to_ace(string(63, 'a') + ".com").empty());
    expect(Resolver::domain_to_ace(string(250, 'a') + ".b").empty());
    expect(Resolver::normalize_domain("A.B") == "a.b");
    if (ace.empty())		// built without IDN; DNSTestIDN catches breakage
	return;
    expect(ace == "xn--bcher-kva.example");
    expect(Resolver::normalize_domain("XN--BCHER-KVA.example") ==
	"b\xc3\xbc" "cher.example");
    for (uint u = 0; u < 5; ++u) {	// 304 UTF-8 bytes, ~150 as ACE
	for (uint v = 0; v < 20; ++v)
	    longidn += "\xe6\x97\xa5";
	longidn += '.';
    }
    longidn += "jp";
    expect(Resolver::domain_to_ace(longidn).starts_with("xn--"));
}

static void test_packets(void) {
    // pointer loop, truncated name, and a TTL with the high bit set
    static const uchar loop[] = {0, 1, 0x81, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0,
	12};
    static const uchar pkt[] = {0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1,
	'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0xff, 0xff, 0xff, 0xfe, 0, 4,
	1, 2, 3, 4};
    const ResolverResponse r1(loop, sizeof (loop));
    const ResolverResponse r2(pkt, sizeof (pkt));
    const ResolverResponse r3(pkt, sizeof (pkt) - 1);
    const ResolverResponse none;
    const uchar *d = loop + 12;
    uint at = 0, len = 2;
    string dom;
    vector<uchar> big(ResolverResponse::HDRLEN);

    expect(!r1.dn_expand(d, len, dom));
    expect(r1.answers().empty());
    expect(!r2.answers().empty());
    expect(r2.answers().begin()->ttl == 0xfffffffeU);
    expect(a_ip(r2) == "1.2.3.4");	// NOSONAR
    expect(r3.answers().empty());
    for (uint n = 0; n <= sizeof (pkt); ++n) {	// every prefix and bad byte
	const ResolverResponse rp(pkt, n);
	vector<uchar> bad(pkt, pkt + sizeof (pkt));

	expect(rp.answers().empty() == (n < sizeof (pkt)));
	expect(rp.authority().empty());
	if (n < sizeof (pkt)) {
	    bad[n] = 0xff;

	    const ResolverResponse rb(bad.data(), (uint)bad.size());

	    expect(ranges::distance(rb.answers()) <= 1);
	    expect(rb.qend() <= bad.size());
	    expect(ranges::distance(rb.authority()) <= 1);
	}
    }
    expect(none.rcode() == -1 && !none.tc() && none.istempfail());
    d = pkt + 12;
    len = 3;
    expect(r2.dn_expand(d, len, dom) && dom == "a" && len == 0);
    // 63 byte labels chained by pointers: d.c.b.a exceeds 255 wire octets
    for (uchar ch = 'a'; ch <= 'd'; ++ch) {
	const uint off = (uint)big.size();

	big.push_back(63);
	big.insert(big.end(), 63, ch);
	if (ch == 'a') {
	    big.push_back(0);
	} else {
	    big.push_back((uchar)(0xc0 | at >> 8));
	    big.push_back((uchar)at);
	}
	at = off;
    }

    const ResolverResponse r4(big.data(), (uint)big.size());

    d = big.data() + 143;
    len = 66;
    expect(r4.dn_expand(d, len, dom) && dom.size() == 191 && len == 0);
    d = big.data() + at;
    len = 66;
    expect(!r4.dn_expand(d, len, dom) && d == big.data() + at && len == 66);
}

static bool timed(const tchar *key) {
    return ranges::any_of(dtiming.snapshot(), [&](const Timing::Row &row) {
	return row.key == key && row.cnt;
    });
}

static void test_basic(void) {
    ResolverResponse r(ask("a.test"));

    expect(r.rcode() == 0 && a_ip(r) == "192.0.2.1");
    expect(r.answers().begin()->ttl == 60);
    r = ask("A.TEST");
    expect(a_ip(r) == "192.0.2.1");
    expect(ask("a.test", DNSType::AAAA).answers().begin()->rdata.size() == 16);
    expect(ask("a..test").err() == EINVAL);
    expect(ask("cname.test").answers().begin()->type == DNSType::CNAME);
    expect(timed(T("dns::query(127.0.0.1)")));
}

static msec_t t0;

static void until(msec_t ms) {
    const msec_t n = mticks() - t0;

    if (n < ms)
	msleep((ulong)(ms - n));
}

static void test_cache(FakeDNS &dns) {
    constexpr uint N = 8;
    vector<Waiter *> ws;
    vector<Resolver::Request *> drs;
    vector<ResolverResponse> resps(N);

    expect(dns.count("a.test", false, 1) == 1);
    expect(dns.count("a.test", false, 28) == 1);
    for (uint i = 0; i < N; ++i) {
	ws.push_back(&keep<Waiter>(*dsp));
	drs.push_back(&keep<Resolver::Request>(*res));
	drs.back()->query({ *ws.back(), Waiter::done }, &resps[i], DNSMode::UDP,
	    "slow.test");
    }
    for (const auto &w : ws)
	expect(w->wait());
    expect(dns.count("slow.test", false) == 1);
    for (const auto &r : resps)
	expect(a_ip(r) == "192.0.2.1");

    expect(ask("nx.test").rcode() == 3);
    expect(ask("nx.test").rcode() == 3);
    expect(dns.count("nx.test", false) == 1);
    expect(ask("nodata.test").rcode() == 0);
    expect(ask("nodata.test").rcode() == 0);
    expect(dns.count("nodata.test", false) == 1);
    expect(ask("fail.test").rcode() == 2);
    expect(ask("fail.test").rcode() == 2);
    expect(dns.count("fail.test", false) == 2);
}

// cache hits count against the server whose answer was stored
static void test_stats(void) {
    static constexpr string_view sample =
	R"(dns_forward_cache_hits_total{resolver="test",to="127.0.0.1:)";
    PrometheusWriter w(nullptr);
    size_t at;
    string prom;

    expect(timed(T("dns::cache(127.0.0.1)")));
    res->metrics(w);
    prom = w.finish();
    expect((at = prom.find(sample)) != string::npos &&
	(at = prom.find("\"udp\"} ", at)) != string::npos &&
	prom[at + 7] != '0');
}

static void test_ttl(FakeDNS &dns, Resolver &plain) {
    for (const char *nm : {"bigttl.test", "zerottl.test", "partial.test"}) {
	expect(a_ip(ask(nm)) == "192.0.2.1");
	expect(a_ip(ask(nm)) == "192.0.2.1");
	expect(dns.count(nm, false) == 2);
    }
    until(1300);			// cached over a second ago: hits count down
    ResolverResponse r(ask("a.test"));

    expect(dns.count("a.test", false, 1) == 1);
    expect(r.answers().begin()->ttl < 60 && r.answers().begin()->ttl > 50);
    r = ask("nx.test");
    expect(dns.count("nx.test", false) == 1);
    expect(r.authority().begin()->ttl < 30 && r.authority().begin()->ttl > 20);
    for (uint i = 0; i < 2; ++i)
	expect(a_ip(ask("nocache.test", DNSType::A, DNSMode::UDP, false,
	    &plain)) == "192.0.2.1");
    expect(dns.count("nocache.test", false) == 2);
}

static void test_network(FakeDNS &dns) {
    expect(a_ip(ask("drop.test")) == "192.0.2.1");
    expect(dns.count("drop.test", false) == 2);
    expect(a_ip(ask("bad.test")) == "192.0.2.1");

    ResolverResponse r(ask("tc.test"));

    expect(r.tc() && r.answers().empty());
    expect(dns.count("tc.test", true) == 0);
    r = ask("tc.test", DNSType::A, DNSMode::UDP, true);
    expect(!r.tc() && a_ip(r) == "192.0.2.7");
    expect(dns.count("tc.test", true) == 1);
    // the TCP answer is shared with later UDP queries
    expect(a_ip(ask("tc.test")) == "192.0.2.7");
    expect(dns.count("tc.test", false) == 2);
    expect(a_ip(ask("a2.test", DNSType::A, DNSMode::TCP)) == "192.0.2.1");
    expect(dns.count("a2.test", true) == 1);
}

static void test_edns(FakeDNS &dns, Resolver &plain) {
    expect(a_ip(ask("formerr.test")) == "192.0.2.1");
    expect(dns.count("formerr.test", false) == 2);
    expect(a_ip(ask("formerr2.test")) == "192.0.2.1");
    expect(dns.count("formerr2.test", false) == 1);
    expect(a_ip(ask("noedns.test", DNSType::A, DNSMode::UDP, false, &plain)) ==
	"192.0.2.1");
    for (const auto &s : dns.seen()) {
	if (s.name == "a.test")
	    expect(s.opt && s.optsize == 1232);
	else if (s.name == "noedns.test" || s.name == "formerr2.test")
	    expect(!s.opt);
    }
}

static void test_ids(FakeDNS &dns) {
    vector<ushort> ids;
    uint seq = 0;

    for (uint i = 0; i < 20; ++i)
	(void)ask(format("id{}.test", i).c_str());
    for (const auto &s : dns.seen())
	if (s.name.starts_with("id"))
	    ids.push_back(s.id);
    expect(ids.size() == 20);
    for (size_t i = 1; i < ids.size(); ++i)
	if (ids[i] == (ushort)(ids[i - 1] + 1))
	    ++seq;
    expect(seq < 10);
}

static int lookup(const string &host, vector<tstring> &ips) {
    Waiter &w = keep<Waiter>(*dsp);
    Resolver::Addr &ra = keep<Resolver::Addr>(*res);

    ips.clear();
    ra.lookup({ w, Waiter::done }, host, 80);
    expect(w.wait());
    for (const Sockaddr &sa : ra.addresses())
	ips.push_back(sa.ip());
    return ra.err();
}

static void test_addr(void) {
    Waiter &w = keep<Waiter>(*dsp);
    Resolver::Addr &ra = keep<Resolver::Addr>(*res);

    ra.lookup({ w, Waiter::done }, "a.test", 25);
    expect(w.wait() && ra.err() == 0);

    vector<tstring> ips;

    for (const Sockaddr &sa : ra.addresses()) {
	ips.push_back(sa.ip());
	expect(sa.port() == 25 && sa.requestedhost() == T("a.test"));
    }
    expect(ips.size() == 2 && ranges::contains(ips, T("192.0.2.1")) &&
	ranges::contains(ips, T("2001:db8::1")));

    Waiter &w2 = keep<Waiter>(*dsp);

    ra.lookup({ w2, Waiter::done }, "nx.test", 25);
    expect(w2.wait() && ra.err() == ENOENT && ra.addresses().empty());

    Waiter &w3 = keep<Waiter>(*dsp);

    ra.lookup({ w3, Waiter::done }, "127.0.0.9", 80);
    expect(w3.wait() && ra.err() == 0 && ra.addresses()[0].ip() ==
	T("127.0.0.9") && ra.addresses()[0].port() == 80);

    Waiter &w4 = keep<Waiter>(*dsp);

    ra.lookup({ w4, Waiter::done }, "MyHost.test", 80);
    expect(w4.wait() && ra.err() == 0 && ra.addresses()[0].ip() ==
	T("192.0.2.99"));

    // one dot meets ndots=1 so is tried first, then each search domain
    Waiter &w5 = keep<Waiter>(*dsp);

    ra.lookup({ w5, Waiter::done }, "x", 80);
    expect(w5.wait() && ra.err() == 0 && ra.addresses()[0].ip() ==
	T("192.0.2.5"));

    Waiter &w6 = keep<Waiter>(*dsp);

    ra.lookup({ w6, Waiter::done }, "2001:db8::7", 80);
    expect(w6.wait() && ra.err() == 0 && ra.addresses()[0].ip() ==
	T("2001:db8::7") && ra.addresses()[0].port() == 80);

    Waiter &w7 = keep<Waiter>(*dsp);

    ra.lookup({ w7, Waiter::done }, "myhost6.test", 80);
    expect(w7.wait() && ra.err() == 0 && ra.addresses()[0].ip() ==
	T("2001:db8::99") && ra.addresses()[0].port() == 80);

    // an invalid hosts address is skipped, so DNS answers
    expect(lookup("badip.test", ips) == 0 && ranges::contains(ips,
	T("192.0.2.1")));

    // a search suffix that makes a name too long is skipped
    const string longname(string(63, 'a') + '.' + string(63, 'b') + '.' +
	string(63, 'c') + '.' + string(49, 'd') + ".dom.test");
    Waiter &w9 = keep<Waiter>(*dsp);
    Waiter &w10 = keep<Waiter>(*dsp);

    ra.lookup({ w9, Waiter::done }, longname, 80);
    expect(w9.wait() && ra.err() == ENOENT);
    ra.lookup({ w10, Waiter::done }, longname + longname, 80);
    expect(w10.wait() && ra.err() == EINVAL);
}

static void test_lookups(void) {
    vector<tstring> ips;
    char host[256] = "";
    Socket s(SOCK_DGRAM);
    const bool v6 = s.open(AF_INET6) && s.connect(Sockaddr(T("::1"), 9,
	Sockaddr::UDP6));
    const auto loop = [&ips] {
	return ips.size() == 2 && ranges::contains(ips, T("127.0.0.1")) &&
	    ranges::contains(ips, T("::1"));
    };

    expect(lookup("chain.test", ips) == 0 && ips.size() == 1 &&
	ips[0] == T("192.0.2.3"));
    expect(lookup("owner.test", ips) == ENOENT);	// unrelated owner
    expect(lookup("sf", ips) == 0 && ranges::contains(ips, T("192.0.2.1")));
    expect(lookup("fail.test", ips) == EAGAIN);
    expect(lookup("localhost", ips) == 0 && loop());
    expect(lookup("a.LocalHost.", ips) == 0 && loop());
    // RFC 6724 prefers usable ::1 over 127.0.0.1
    expect(lookup("pair.test", ips) == 0 && loop() && (!v6 ||
	ips[0] == T("::1")));
    if (!gethostname(host, sizeof (host) - 1))
	expect(lookup(host, ips) == 0 && !ips.empty());
}

static void test_mxptr(void) {
    vector<string> mx;
    string nm;
    const auto getmx = [&mx](const char *domain) {
	Waiter &w = keep<Waiter>(*dsp);
	Resolver::MX &r = keep<Resolver::MX>(*res);

	r.lookup({ w, Waiter::done }, domain);
	expect(w.wait());
	mx = r.hosts();
	return r.err();
    };
    const auto getptr = [&nm](const tchar *ip) {
	Waiter &w = keep<Waiter>(*dsp);
	Resolver::Name &r = keep<Resolver::Name>(*res);

	r.lookup({ w, Waiter::done }, Sockaddr(ip));
	expect(w.wait());
	nm = r.name();
	return r.err();
    };

    expect(getmx("MX.test.") == 0 && mx == vector<string>{"a.test",
	"b.test"});
    expect(getmx("a.test") == 0 && mx == vector<string>{"a.test"});
    expect(getmx("nullmx.test") == ENODATA && mx.empty());
    expect(getmx("nx.test") == ENOENT && mx.empty());
    expect(getptr(T("192.0.2.99")) == 0 && nm == "myhost.test");
    expect(getptr(T("192.0.2.1")) == 0 && nm == "ptr.test");
    expect(getptr(T("2001:db8::1")) == 0 && nm == "ptr6.test");
    expect(getptr(T("::ffff:192.0.2.1")) == 0 && nm == "ptr.test");
    expect(getptr(T("192.0.2.200")) == ENOENT && nm.empty());
}

// UDP names are 0x20 randomized; TCP and randomcase=false ones are not
static void test_case(FakeDNS &dns) {
    bool upper = false;

    for (const auto &s : dns.seen()) {
	if (s.tcp || s.name == "noedns.test")
	    expect(!s.upper);
	else if (s.name.starts_with("id"))
	    upper |= s.upper;
    }
    expect(upper);
}

// RFC 8767 stale answers while the server fails; busy names prefetch
static void test_stale(FakeDNS &dns, Resolver &rc) {
    ResolverResponse r;

    until(1100);
    r = ask("flip.test");
    expect(a_ip(r) == "192.0.2.1" && r.answers().begin()->ttl == 30);
    expect(a_ip(ask("flip.test")) == "192.0.2.1");
    expect(dns.count("flip.test", false) == 2);
    expect(ask("flip2.test", DNSType::A, DNSMode::UDP, false, &rc).rcode() ==
	2);					// servestale=false
    expect(ask("nxshort.test").rcode() == 3);
    expect(dns.count("nxshort.test", false) == 2);
    until(1900);				// last 10% of the 2s TTL
    expect(a_ip(ask("pre.test")) == "192.0.2.1");
    expect(a_ip(ask("once.test")) == "192.0.2.1");
    until(2000);
    expect(dns.count("once.test", false) == 1);	// one hit: no prefetch
    expect(dns.count("pre.test", false) == 2);
    expect(a_ip(ask("pre.test")) == "192.0.2.1");
}

// a changed hosts file applies on the reload timer without refresh()
static void test_reload(void) {
    vector<tstring> ips;

    expect(lookup("reload.test", ips) == 0 && ips.size() == 1 &&
	ips[0] == T("192.0.2.77"));
}

// resolvconf file: search dom.test, ndots:2 no-aaaa use-vc no-tld-query
static void test_resolvconf(FakeDNS &dns, Resolver &rc) {
    Waiter &w = keep<Waiter>(*dsp);
    Waiter &w2 = keep<Waiter>(*dsp);
    Resolver::Addr &ra = keep<Resolver::Addr>(rc);
    vector<tstring> ips;

    ra.lookup({ w, Waiter::done }, "rc.test", 80);
    expect(w.wait() && ra.err() == 0);
    for (const Sockaddr &sa : ra.addresses())
	ips.push_back(sa.ip());
    expect(ips.size() == 1 && ips[0] == T("192.0.2.1"));
    expect(dns.count("rc.test.dom.test", true) == 1);
    expect(dns.count("rc.test", true, 1) == 1);
    expect(dns.count("rc.test", true, 28) == 0);
    expect(dns.count("rc.test", false) == 0);
    ra.lookup({ w2, Waiter::done }, "rcx", 80);
    expect(w2.wait() && ra.err() == ENOENT);
    expect(dns.count("rcx.dom.test", true) == 1);
    expect(dns.count("rcx", true) + dns.count("rcx", false) == 0);

    Waiter &w3 = keep<Waiter>(*dsp);
    Resolver::MX &mx = keep<Resolver::MX>(rc);

    mx.lookup({ w3, Waiter::done }, "rcmx.test");
    expect(w3.wait() && mx.err() == 0);
    expect(dns.count("rcmx.test", true, 15) == 1);
}

#ifndef _WIN32
// LOCALDOMAIN replaces the file's search list; RES_OPTIONS ndots:1 asks e.x
static void test_env(FakeDNS &dns, Resolver &env) {
    vector<tstring> ips;
    Resolver *saved = res;

    res = &env;
    expect(lookup("e", ips) == 0 && ips.size() == 1);
    expect(dns.count("e.env.test", true) == 1);
    expect(lookup("e.x", ips) == 0 && ips.size() == 1);
    expect(dns.count("e.x", true, 1) == 1 && !dns.count("e.x.env.test", true));
    res = saved;
}
#endif

// a refused query moves on to the next server
static void test_refused(FakeDNS &dns, FakeDNS &bad, Resolver &multi) {
    for (const char *nm : {"r1.test", "r2.test"}) {
	expect(a_ip(ask(nm, DNSType::A, DNSMode::UDP, false, &multi)) ==
	    "192.0.2.1");
	expect(bad.count(nm, false) == 1 && dns.count(nm, false) == 1);
    }
}

// corrupt replies must complete without crashing or reading out of bounds
static constexpr uint CORRUPT = 1500;

static void corrupt_pass(void) {
    string dom;

    for (uint i = 0; i < CORRUPT; ++i) {
	const string name = format("{}.corrupt.test", i);
	const ResolverResponse r = ask(name.c_str(), (i % 3) ? DNSType::A :
	    DNSType::AAAA, (i % 5) ? DNSMode::UDP : DNSMode::TCP, true);

	for (const auto &records : {r.answers(), r.authority()}) {
	    for (const auto &rr : records) {
		const uchar *p = rr.rdata.data();
		uint len = (uint)rr.rdata.size();

		(void)r.dn_expand(p, len, dom);
	    }
	}
	expect(r.qend() <= r.getLen() && r.rcode_str());
    }
}

static void test_corrupt(void) {
    Resolver::Addr &ra = keep<Resolver::Addr>(*res);

    corrupt_pass();
    for (uint i = 0; i < 200; ++i) {
	Waiter &w = keep<Waiter>(*dsp);

	ra.lookup({ w, Waiter::done }, format("{}.corrupt.test", CORRUPT + i),
	    80);
	expect(w.wait());
    }
}

// start every timed scenario so they all wait on one clock
static void test_prime(FakeDNS &dns, Resolver &rc) {
    expect(ask("nxshort.test").rcode() == 3);
    expect(ask("nxshort.test").rcode() == 3);
    expect(dns.count("nxshort.test", false) == 1);
    expect(a_ip(ask("flip.test")) == "192.0.2.1");
    expect(a_ip(ask("flip2.test", DNSType::A, DNSMode::UDP, false, &rc)) ==
	"192.0.2.1");
    expect(a_ip(ask("once.test")) == "192.0.2.1");
    for (uint i = 0; i < 5; ++i)		// with the next: prefetchhits
	expect(a_ip(ask("pre.test")) == "192.0.2.1");
    t0 = mticks();
}

static int unit(void) {
    Config cfg;
    Dispatcher d(cfg);
    FakeDNS bad(d), dns(d);
    const tstring hosts(T("dnstest.hosts"));
    const tstring rcfile(T("dnstest.resolv"));
    tchar port[8];

    if (!d.start(4)) {
	tcerr << T("dnstest: unable to start dispatcher") << endl;
	return 1;
    }
    if (!dns.start()) {
	tcerr << T("dnstest: unable to start nameserver") << endl;
	return 1;
    }
    bad.refuse();
    if (!bad.start()) {
	tcerr << T("dnstest: unable to start nameserver") << endl;
	return 1;
    }
    ofstream(hosts.c_str()) << "192.0.2.99 myhost.test alias.test\n"
	"2001:db8::99 myhost6.test\n300.0.0.1 badip.test\n"
	"127.0.0.1 pair.test\n::1 pair.test\n";
    to_str(port, port + std::size(port), dns.port());
    const tstring ns(tstring(T("127.0.0.1:")) + port);
    for (const tchar *sect : {T("dns.resolver.test"),
	T("dns.resolver.plain")}) {
	cfg.set(T("nameservers"), ns.c_str(), sect);
	cfg.set(T("retransmit"), 0.3, sect);
	cfg.set(T("search"), T("dom.test"), sect);
	cfg.set(T("addrconfig"), false, sect);
    }
    cfg.set(T("reload"), 1.0, T("dns.resolver.test"));
    cfg.set(T("randomcase"), false, T("dns.resolver.plain"));
    cfg.set(T("servestale"), false, T("dns.resolver.rc"));
    cfg.set(T("hosts"), hosts.c_str(), T("dns.resolver.test"));
    cfg.set(T("hosts"), T(""), T("dns.resolver.plain"));
    cfg.set(T("cachetime"), 0.0, T("dns.resolver.plain"));
    cfg.set(T("edns"), false, T("dns.resolver.plain"));
    ofstream(rcfile.c_str()) << "search dom.test\n"
	"options ndots:2 no-aaaa use-vc no-tld-query\n";
    cfg.set(T("nameservers"), ns.c_str(), T("dns.resolver.rc"));
    cfg.set(T("resolvconf"), rcfile.c_str(), T("dns.resolver.rc"));
    cfg.set(T("nameservers"), ns.c_str(), T("dns.resolver.env"));
    cfg.set(T("resolvconf"), rcfile.c_str(), T("dns.resolver.env"));
    to_str(port, port + std::size(port), bad.port());
    // bad first: without balance it is always asked first
    cfg.set(T("nameservers"), (tstring(T("127.0.0.1:")) + port + T(",") +
	ns).c_str(), T("dns.resolver.multi"));
    cfg.set(T("balance"), false, T("dns.resolver.multi"));
    cfg.set(T("hosts"), T(""), T("dns.resolver.multi"));
    Resolver env, multi, plain, rc, resolver;

    dsp = &d;
    res = &resolver;
    resolver.init(d, T("test"));
    plain.init(d, T("plain"));
    rc.init(d, T("rc"));
    resolver.refresh();
    plain.refresh();
    rc.refresh();
    multi.init(d, T("multi"));
    multi.refresh();
    env.init(d, T("env"));
#ifndef _WIN32
    (void)setenv("LOCALDOMAIN", "env.test", 1);
    (void)setenv("RES_OPTIONS", "ndots:1", 1);
    env.refresh();
    (void)unsetenv("LOCALDOMAIN");
    (void)unsetenv("RES_OPTIONS");
#endif
    test_domains();
    test_packets();
    test_basic();
    test_prime(dns, rc);
    test_cache(dns);
    test_stats();
    test_network(dns);
    test_edns(dns, plain);
    ofstream(hosts.c_str(), ios::app) << "192.0.2.77 reload.test\n";
    corrupt_pass();			// both after edns: a reload resets it
    test_ttl(dns, plain);
    test_ids(dns);
    test_case(dns);
    test_addr();
    test_lookups();
    test_mxptr();
    test_resolvconf(dns, rc);
#ifndef _WIN32
    test_env(dns, env);
#endif
    test_refused(dns, bad, multi);
    test_stale(dns, rc);
    test_reload();
    test_corrupt();
    d.stop();
    kept.clear();
    (void)tunlink(hosts.c_str());
    (void)tunlink(rcfile.c_str());
    if (!fails)
	tcout << T("dnstest: ok") << endl;
    return fails != 0;
}

static atomic loops(LLONG_MAX);
static atomic_bool qflag;
static TestStats stats;
static atomic<uint> seqno;
static bool idn;
static DNSType qtype = DNSType::A;
static uint naddrs = 1;

static inline bool loop_exit(void) {
    return loops.fetch_sub(1, memory_order_relaxed) <= 0 || qflag;
}

class LoadClient: public DispatchTimer {
public:
    LoadClient(Dispatcher &d, Resolver &r, DNSMode m, ulong w):
	DispatchTimer(d), dr(*this, r), mode(m), wait(w) {}

    void run(ulong msec) { timeout(start, msec); }

private:
    DSP_DECLARE(LoadClient, done);
    DSP_DECLARE(LoadClient, start);

    usec_t begin = 0;
    Resolver::Request dr;
    DNSMode mode;
    ResolverResponse resp;
    ulong wait;
};

void LoadClient::start(void) {
    if (loop_exit())
	return;
    const string name(format("{}{}.load.test", idn ? "b\xc3\xbc" : "h",
	seqno.fetch_add(1, memory_order_relaxed)));

    begin = uticks();
    dr.query({ *this, done }, &resp, mode, name, qtype, DNSClass::INTERNET,
	true);
}

void LoadClient::done(void) {
    uint n = 0;

    for (const auto &rr : resp.answers())
	if (rr.type == qtype)
	    ++n;
    if (!resp.err() && !resp.rcode() && !resp.tc() && n == (qtype ==
	DNSType::A || qtype == DNSType::AAAA ? naddrs : 0)) {
	stats.success(uticks() - begin);
    } else {
	stats.error();
	dloge(T("query err="), resp.err(), T("rcode="), resp.rcode(), T("tc="),
	    resp.tc(), T("answers="), n);
    }
    if (wait)
	timeout(start, wait);
    else
	start();
}

static void signal_handler(int) { qflag = true; }

static int usage(void) {
    tcerr << T("Usage: dnstest\n")
	T("\t[-c]\n")
	T("\t[-d delay]\n")
	T("\t[-e queries]\n")
	T("\t[-edns size]\n")
	T("\t[-h host[:port]]\n")
	T("\t[-idn]\n")
	T("\t[-l loops]\n")
	T("\t[-m udp|tcp]\n")
	T("\t[-n addrs]\n")
	T("\t[-p threads]\n")
	T("\t[-r a|aaaa|cname|mx|ns|ptr|soa|txt]\n")
	T("\t[-s]\n")
	T("\t[-t timeout]\n")
	T("\t[-u]\n")
	T("\t[-v*]\n")
	T("\t[-w wait]") << endl;
    return 1;
}

int tmain(int argc, const tchar * const argv[]) {
    bool client = true, server = true;
    ulong delay = 0, tmt = 10000, wait = 0;
    uint ednssize = 1232, sockets = 20, threads = 4;
    Config cfg;
    Dispatcher d(cfg);
    FakeDNS dns(d);
    const tchar *host = nullptr;
    int i;
    DNSMode mode = DNSMode::UDP;
    Sockaddr sa;

    for (i = 1; i < argc; i++) {
	if (!tstricmp(argv[i], T("-c"))) {
	    server = false;
	} else if (!tstricmp(argv[i], T("-d")) && i + 1 < argc) {
	    delay = tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-e")) && i + 1 < argc) {
	    sockets = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-edns")) && i + 1 < argc) {
	    ednssize = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-h")) && i + 1 < argc) {
	    host = argv[++i];
	} else if (!tstricmp(argv[i], T("-idn"))) {
	    idn = true;
	} else if (!tstricmp(argv[i], T("-l")) && i + 1 < argc) {
	    loops = atoi<llong>(argv[++i]);
	} else if (!tstricmp(argv[i], T("-m")) && i + 1 < argc) {
	    const tchar *m = argv[++i];

	    if (!tstricmp(m, T("tcp")))
		mode = DNSMode::TCP;
	    else if (tstricmp(m, T("udp")))
		return usage();
	} else if (!tstricmp(argv[i], T("-n")) && i + 1 < argc) {
	    naddrs = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-p")) && i + 1 < argc) {
	    threads = (uint)tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-r")) && i + 1 < argc) {
	    using enum DNSType;
	    static const pair<const tchar *, DNSType> types[] = {
		{T("a"), A}, {T("aaaa"), AAAA}, {T("cname"), CNAME},
		{T("mx"), MX}, {T("ns"), NS}, {T("ptr"), PTR}, {T("soa"), SOA},
		{T("txt"), TXT}
	    };

	    const auto *it = ranges::find_if(types, [&](const auto &t) {
		return !tstricmp(t.first, argv[i + 1]);
	    });

	    if (it == ranges::end(types))
		return usage();
	    qtype = it->second;
	    ++i;
	} else if (!tstricmp(argv[i], T("-s"))) {
	    client = false;
	} else if (!tstricmp(argv[i], T("-t")) && i + 1 < argc) {
	    tmt = tstrtoul(argv[++i], nullptr, 10);
	} else if (!tstricmp(argv[i], T("-u"))) {
	    return unit();
	} else if (!tstricmp(argv[i], T("-v"))) {
	    dlog.level(dlog.level() >= Log::Debug ? Log::Trace : Log::Debug);
	} else if (!tstricmp(argv[i], T("-w")) && i + 1 < argc) {
	    wait = tstrtoul(argv[++i], nullptr, 10);
	} else {
	    return usage();
	}
    }
    if (naddrs < 1 || naddrs > 100 || ednssize > 4096 || !sockets ||
	!threads) {
	tcerr << T("dnstest: invalid -n, -edns, -e or -p") << endl;
	return 1;
    }
    if (idn && Resolver::domain_to_ace("\xc3\xbc.example").empty()) {
	tcerr << T("dnstest: -idn requires idn2") << endl;
	return 1;
    }
    if (!server && !host) {
	tcerr << T("dnstest: -c requires -h") << endl;
	return 1;
    }
    if (!sa.set(host ? host : T("127.0.0.1:5353"), Sockaddr::UDP)) {
	tcerr << T("dnstest: unknown host ") << host << endl;
	return 1;
    }
    signal(SIGINT, signal_handler);
    setlimits();
    if (dlog.level() >= Log::Debug)
	dlog.buffer(true);
    if (!d.start(threads, 32 * 1024)) {
	tcerr << T("dnstest: unable to start dispatcher") << endl;
	return 1;
    }
    if (server) {
	dns.configure(naddrs, min(threads, 4U), false);
	if (!dns.start(sa.ip().c_str(), client && !host ? (ushort)0 :
	    sa.port())) {
	    tcerr << T("dnstest: unable to listen on ") << sa.str() << endl;
	    return 1;
	}
	if (client && !host)
	    sa.port(dns.port());
    }
    if (!client) {
	tcout << T("dnstest: listening on ") << sa.str() << endl;
	while (!qflag)
	    msleep(100);
	d.stop();
	tcout << T("queries=") << dns.queries() << T(" truncated=") <<
	    dns.truncs() << endl;
	return -1;
    }

    const tchar *sect = T("dns.resolver.load");
    tchar port[8];

    to_str(port, port + std::size(port), sa.port());
    const tstring ns(sa.ip() + T(":") + port);

    cfg.set(T("nameservers"), ns.c_str(), sect);
    cfg.set(T("hosts"), T(""), sect);
    cfg.set(T("timeout"), (double)tmt / 1000.0, sect);
    cfg.set(T("edns"), ednssize != 0, sect);
    if (ednssize)
	cfg.set(T("ednssize"), (double)ednssize, sect);
    cfg.set(T("cachetime"), 0.0, sect);
    cfg.set(T("udpsockets"), (double)threads, sect);
    cfg.set(T("tcpsockets"), (double)threads, sect);

    Resolver resolver;

    resolver.init(d, T("load"));
    resolver.refresh();
    dlogi(Log::mod(T("dns")), Log::cmd(T("dnstest")), Log::kv(T("addr"), ns),
	Log::kv(T("mode"), mode == DNSMode::TCP ? T("tcp") : T("udp")),
	Log::kv(T("addrs"), naddrs), Log::kv(T("edns"), ednssize));
    dlog.flush();

    vector<unique_ptr<LoadClient>> clients;

    for (uint u = 0; u < sockets; u++) {
	clients.emplace_back(new LoadClient(d, resolver, mode, wait));
	clients.back()->run(u * max(delay, wait / sockets));
    }
    Thread::MainThread.priority(10);
    stats.start();
    do {
	if (d.waitForMain(1000))
	    break;
	stats.print(!qflag && loops.load(memory_order_relaxed) <= 0);
    } while (loops.load() > 0 && !qflag);
    d.stop();
    stats.print(true);
    clients.clear();
    if (server)
	tcout << T("queries=") << dns.queries() << T(" truncated=") <<
	    dns.truncs() << endl;
    return qflag ? -1 : stats.failed() ? 1 : 0;
}
