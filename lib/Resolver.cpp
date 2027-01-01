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
#include <queue>
#include <random>
#include <sstream>
#include <sys/stat.h>
// Xcode can't probe for libidn2; autolink needs -fms-extensions on Darwin
#if defined(BLISTER_IDN2_AUTO) && __has_include(<idn2.h>)
#define HAVE_IDN2
#pragma comment(lib, "idn2")
#endif
#ifdef HAVE_IDN2
#include <idn2.h>
#endif
#ifdef _WIN32
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "normaliz.lib")
#else
#include <ifaddrs.h>
#include <net/if.h>
#endif
#include "Config.h"
#include "HTTPServer.h"
#include "Log.h"
#include "Resolver.h"
#include "Timing.h"

static constexpr int ERR_COUNT = 2;
static constexpr usec_t ERR_TIME = 1000000;
static constexpr usec_t EWMA_DIV = 100;
static constexpr uint HDRLEN = ResolverResponse::HDRLEN;
static constexpr uint MAXUDP = 4096;
static constexpr uint MAXWIRE = 255;
static constexpr uint OPTLEN = 11;
static constexpr uint PREFETCH_SECS = 30;	// hit rate for long TTLs
static constexpr const char *RCODES[] = {
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
    "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "RCODE11",
    "RCODE12", "RCODE13", "RCODE14", "RCODE15"
};
static constexpr uint RTT_BUCKETS = 17;
// CoreDNS forward buckets: 250us doubling to 8.192s, then +Inf
static constexpr double RTT_BOUNDS[RTT_BUCKETS - 1] = {
    0.00025, 0.0005, 0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128,
    0.256, 0.512, 1.024, 2.048, 4.096, 8.192
};
static constexpr msec_t STALE_RECHECK = 30000;	// RFC 8767 suggested values
static constexpr uint STALE_TTL = 30;

static __forceinline uint be16(const uchar *p) {
    return (uint)(p[0] << 8 | p[1]);
}

static __forceinline uint be32(const uchar *p) {
    return (uint)p[0] << 24 | (uint)p[1] << 16 | (uint)p[2] << 8 | p[3];
}

ResolverResponse::ResolverResponse(const void *data, uint size): len(size) {
    auto p = make_shared_for_overwrite<uchar[]>(size);

    ranges::copy_n(static_cast<const uchar *>(data), size, p.get());
    buf = std::move(p);
}

ResolverResponse::ResolverResponse(const uchar *data, uint size, uint qend):
    len(size) {
    auto p = make_shared_for_overwrite<uchar[]>(size);

    ranges::copy_n(data, size, p.get());
    for (uint u = HDRLEN; u + 4 < qend; ++u)
	p[u] = (uchar)ascii_fold<uchar>(p[u]);
    buf = std::move(p);
}

ResolverResponse ResolverResponse::aged(uint secs, uint stale) const {
    if (!secs && !stale)
	return *this;

    ResolverResponse r;
    auto p = make_shared_for_overwrite<uchar[]>(len);
    uchar *b = p.get();
    uint off = qend();
    Record rec;

    ranges::copy_n(buf.get(), len, b);
    for (uint n = off ? ancount() + nscount() + be16(buf.get() + 10) : 0; n &&
	(off = record(off, rec)); --n) {
	if (rec.type != (DNSType)41) {		// OPT TTL holds flags
	    uchar *t = b + (rec.rdata.data() - buf.get()) - 6;
	    const uint v = stale ? stale : rec.ttl > secs ? rec.ttl - secs : 0;

	    t[0] = (uchar)(v >> 24);
	    t[1] = (uchar)(v >> 16);
	    t[2] = (uchar)(v >> 8);
	    t[3] = (uchar)v;
	}
    }
    r.buf = std::move(p);
    r.len = len;
    return r;
}

uint ResolverResponse::ancount(void) const {
    return len < HDRLEN ? 0 : be16(buf.get() + 6);
}

ResolverResponse::Records ResolverResponse::answers(void) const {
    const uint off = qend();

    return off ? Records(*this, off, ancount()) : Records();
}

ResolverResponse::Records ResolverResponse::authority(void) const {
    uint off = qend();
    Record rec;

    for (uint n = ancount(); off && n; --n)
	off = record(off, rec);
    return off ? Records(*this, off, nscount()) : Records();
}

bool ResolverResponse::dn_expand(const uchar *&data, uint &length, string
    &domain) const {
    const uchar *d = data, *next = nullptr;
    uint hops = 0, l = length, nextl = 0, wire = 1;

    domain.clear();
    while (l) {
	uint c = *d++;

	--l;
	if (!c) {
	    data = next ? next : d;
	    length = next ? nextl : l;
	    return true;
	}
	if ((c & 0xc0) == 0xc0) {
	    if (!l || ++hops > 127)
		break;
	    c = ((c & 0x3f) << 8) | *d++;
	    if (!next) {
		next = d;
		nextl = l - 1;
	    }
	    if (c >= len)
		break;
	    d = buf.get() + c;
	    l = len - c;
	    continue;
	}
	if (c > 63 || c > l || (wire += c + 1) > MAXWIRE)
	    break;
	if (!domain.empty())
	    domain += '.';
	for (l -= c; c; --c) {
	    const uchar ch = *d++;

	    if (ch <= 0x20 || ch >= 0x7f) {
		domain += '\\';
		domain += (char)('0' + ch / 100);
		domain += (char)('0' + ch % 100 / 10);
		domain += (char)('0' + ch % 10);
	    } else {
		if (string_view(R"x("().;\@$)x").contains((char)ch))
		    domain += '\\';
		domain += (char)ch;
	    }
	}
    }
    domain.clear();
    return false;
}

ushort ResolverResponse::id(void) const {
    return len < 2 ? (ushort)0 : (ushort)be16(buf.get());
}

bool ResolverResponse::name(const uchar *p, string &domain) const {
    uint l = len - (uint)(p - buf.get());

    if (!dn_expand(p, l, domain))
	return false;
    ranges::transform(domain, domain.begin(), ascii_fold<char>);
    return true;
}

uint ResolverResponse::nscount(void) const {
    return len < HDRLEN ? 0 : be16(buf.get() + 8);
}

uint ResolverResponse::qend(void) const {
    uint off = HDRLEN;

    if (len < HDRLEN)
	return 0;
    for (uint n = be16(buf.get() + 4); n; --n) {
	off = skip_name(buf.get(), len, off);
	if (!off || off + 4 > len)
	    return 0;
	off += 4;
    }
    return off;
}

const char *ResolverResponse::rcode_str(void) const {
    const int rc = rcode();

    return rc < 0 ? "BADPACKET" : RCODES[rc];
}

uint ResolverResponse::record(uint off, Record &rec) const {
    const uchar *b = buf.get();
    const uint toff = skip_name(b, len, off);

    if (!toff || len - toff < 10)
	return 0;
    const uint rdlen = be16(b + toff + 8);

    if (rdlen > len - toff - 10)
	return 0;
    rec.name = off;
    rec.type = (DNSType)be16(b + toff);
    rec.dnsclass = (DNSClass)be16(b + toff + 2);
    rec.ttl = be32(b + toff + 4);
    rec.rdata = span<const uchar>(b + toff + 10, rdlen);
    return toff + 10 + rdlen;
}

// offset after the name starting at off, or 0 if malformed
uint ResolverResponse::skip_name(const uchar *b, uint len, uint off) {
    while (off < len) {
	const uint c = b[off];

	if (!c)
	    return off + 1;
	if (c >= 0xc0)
	    return off + 2 <= len ? off + 2 : 0;
	if (c & 0xc0)
	    return 0;
	off += c + 1;
    }
    return 0;
}

// A DNS query packet: header, one question and an optional EDNS0 OPT record
// cppcheck-suppress noConstructor
class Resolver::Query {
public:
    static constexpr uint MAXSIZE = HDRLEN + MAXWIRE + 4 + OPTLEN;

    bool operator ==(const Query &o) const {
	return qlen == o.qlen && !memcmp(buf + HDRLEN, o.buf + HDRLEN, qlen -
	    HDRLEN);
    }
    const uchar *data(void) const { return buf; }
    size_t hash(void) const { return rapid_hash(buf + HDRLEN, qlen - HDRLEN); }
    ushort id(void) const { return (ushort)be16(buf); }
    tstring name(void) const;
    bool opt(void) const { return len > qlen; }
    uint qsize(void) const { return qlen; }
    uint size(void) const { return len; }

    void id(ushort v) {
	buf[0] = (uchar)(v >> 8);
	buf[1] = (uchar)v;
    }
    void opt(bool on) {
	len = (ushort)(qlen + (on && optsz ? OPTLEN : 0));
	buf[11] = (uchar)(len > qlen);
    }
    // 0x20 bits: a reply must echo the random letter case
    void randcase(uint64_t bits) {
	for (uchar *p = buf + HDRLEN; p < buf + qlen - 4; ++p) {
	    if ((uchar)(*p - 'a') < 26) {
		*p ^= (uchar)((bits & 1) << 5);
		bits = rotr(bits, 1);
	    }
	}
    }
    bool set(string_view qname, DNSType type, DNSClass cls, ushort optsize);
    // question is a wire format name, type and class
    void set(const uchar *question, uint qsz, ushort optsize) {
	memcpy(buf + HDRLEN, question, qsz);
	finish(HDRLEN + qsz, optsize);
    }

    // ASCII name to wire format: 0 ok, 1 invalid, 2 non-ASCII. Lowercases
    static int wire_name(uchar *out, string_view name, uint &n);

private:
    void finish(uint qsz, ushort optsize);

    uchar buf[MAXSIZE] = {};
    ushort len = 0, optsz = 0, qlen = 0;
};

tstring Resolver::Query::name(void) const {
    string s;

    for (const uchar *p = buf + HDRLEN; *p; p += (size_t)*p + 1) {
	if (!s.empty())
	    s += '.';
	s.append((const char *)p + 1, *p);
    }
    return astringtotstring(s);
}

bool Resolver::Query::set(string_view qname, DNSType type, DNSClass cls,
    ushort optsize) {
    uint n;
    uchar *p;
    int rc = wire_name(buf + HDRLEN, qname, n);

    if (rc == 2) {
	const string ace(Resolver::domain_to_ace(qname));

	rc = ace.empty() ? 1 : wire_name(buf + HDRLEN, ace, n);
    }
    if (rc)
	return false;
    p = buf + HDRLEN + n;
    p[0] = (uchar)(to_underlying(type) >> 8);
    p[1] = (uchar)to_underlying(type);
    p[2] = (uchar)(to_underlying(cls) >> 8);
    p[3] = (uchar)to_underlying(cls);
    finish(HDRLEN + n + 4, optsize);
    return true;
}

int Resolver::Query::wire_name(uchar *out, string_view name, uint &n) {
    uchar *lp = out;
    uchar *p = out + 1;

    if (name.size() > 1 && name.back() == '.')
	name.remove_suffix(1);
    if (name == ".") {
	*out = 0;
	n = 1;
	return 0;
    }
    if (name.empty())
	return 1;
    if (name.size() > MAXWIRE - 2)	// a long IDN may still fit as ACE
	return ranges::any_of(name, [](char c) { return (uchar)c >= 0x80; }) ?
	    2 : 1;
    for (const char ch : name) {
	const uchar c = (uchar)ch;

	if (c >= 0x80)
	    return 2;
	if (c != '.') {
	    if (p - lp > 63)
		return 1;
	    *p++ = (uchar)ascii_fold<uchar>(c);
	} else if (p - lp == 1) {
	    return 1;
	} else {
	    *lp = (uchar)(p - lp - 1);
	    lp = p++;
	}
    }
    if (p - lp == 1)
	return 1;
    *lp = (uchar)(p - lp - 1);
    *p++ = 0;
    n = (uint)(p - out);
    return 0;
}

void Resolver::Query::finish(uint qsz, ushort optsize) {
    fill_n(buf, HDRLEN, (uchar)0);
    buf[2] = 0x01;				// RD
    buf[5] = 1;					// QDCOUNT
    optsz = optsize;
    qlen = (ushort)qsz;
    if (optsize) {
	uchar *p = buf + qlen;

	fill_n(p, OPTLEN, (uchar)0);
	p[2] = 41;				// OPT
	p[3] = (uchar)(optsize >> 8);		// UDP payload size
	p[4] = (uchar)optsize;
    }
    opt(true);
}

class Resolver::SysConfig {
public:
    // path is a resolv.conf(5) file; if empty Windows asks the adapters
    static SysConfig load(const tstring &path);
    // C deduces from delims so strings convert to the view
    template<class C, class F>
    static void split(type_identity_t<basic_string_view<C>> s, const C
	*delims, F fn) {
	size_t b = 0;

	while ((b = s.find_first_not_of(delims, b)) != s.npos) {
	    const size_t e = s.find_first_of(delims, b);

	    fn(s.substr(b, e == s.npos ? e : e - b));
	    if (e == s.npos)
		break;
	    b = e;
	}
    }

    void domains(string_view list, bool first = false);

    vector<Sockaddr> servers;
    vector<string> search;
    uint attempts = 2, ndots = 1, timeout = 5;	// glibc defaults
    bool noaaaa = false, notld = false, usevc = false;

private:
#ifdef _WIN32
    static void adapters(vector<Sockaddr> &all);
#endif
    void options(string_view list);
    void read(const tstring &path, vector<Sockaddr> &all);
};

Resolver::SysConfig Resolver::SysConfig::load(const tstring &path) {
    SysConfig sys;
    vector<Sockaddr> all;
    const char *env;

    if (!path.empty())
	sys.read(path, all);
#ifdef _WIN32
    else
	adapters(all);
#endif
    if ((env = getenv("LOCALDOMAIN")) != nullptr)
	sys.domains(env);
    if ((env = getenv("RES_OPTIONS")) != nullptr)
	sys.options(env);
    // a local caching nameserver is used only when it is the sole server
    ranges::copy_if(all, back_inserter(sys.servers),
	[](const Sockaddr &sa) { return sa.ip() != T("127.0.0.1"); });
    if (sys.servers.empty())
	sys.servers = std::move(all);
    return sys;
}

#ifdef _WIN32
void Resolver::SysConfig::adapters(vector<Sockaddr> &all) {
    ULONG sz = 16384;
    vector<char> mem;
    ULONG rc;

    do {
	mem.resize(sz);
	rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_UNICAST |
	    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
	    (IP_ADAPTER_ADDRESSES *)mem.data(), &sz);
    } while (rc == ERROR_BUFFER_OVERFLOW);
    if (rc != NO_ERROR)
	return;
    for (const auto *a = (const IP_ADAPTER_ADDRESSES *)mem.data(); a;
	a = a->Next) {
	if (a->OperStatus != IfOperStatusUp)
	    continue;
	for (auto *d = a->FirstDnsServerAddress; d; d = d->Next) {
	    Sockaddr sa(*d->Address.lpSockaddr);

	    sa.port(53);
	    if (ranges::find(all, sa) == all.end())
		all.push_back(sa);
	}
    }
}
#endif

void Resolver::SysConfig::domains(string_view list, bool first) {
    search.clear();
    split(list, ", \t", [this, first](string_view tok) {
	if (tok == "." || (first && !search.empty()))	// root: tried as-is
	    return;

	string &d = search.emplace_back(tok);

	ranges::transform(d, d.begin(), ascii_fold<char>);
    });
}

// glibc limits; other options (rotate, edns0, ...) don't apply
void Resolver::SysConfig::options(string_view list) {
    split(list, " \t", [this](string_view tok) {
	const size_t c = tok.find(':');
	uint v = 0;
	const bool num = c != tok.npos && from_chars(tok.data() + c + 1,
	    tok.data() + tok.size(), v).ec == errc{};

	if (num && tok.starts_with("ndots:"))	// 0 is valid
	    ndots = min(v, 15U);
	else if (v && tok.starts_with("timeout:"))
	    timeout = min(v, 30U);
	else if (v && tok.starts_with("attempts:"))
	    attempts = min(v, 5U);
	else if (tok == "no-aaaa")
	    noaaaa = true;
	else if (tok == "no-tld-query" || tok == "no_tld_query")
	    notld = true;
	else if (tok == "use-vc")
	    usevc = true;
    });
}

// sortlist and unknown keywords are ignored
void Resolver::SysConfig::read(const tstring &path, vector<Sockaddr> &all) {
    ifstream in(path.c_str());
    string line;
    bool searched = false;

    while (getline(in, line)) {
	istringstream ss(line);
	string key, tok;

	ss >> key;
	if (key == "nameserver") {
	    Sockaddr sa;

	    ss >> tok;			// getaddrinfo keeps an IPv6 %scope
	    if (sa.set(astringtotstring(tok).c_str(), Sockaddr::UDP)) {
		if (!sa.port())
		    sa.port(53);
		all.push_back(sa);
	    }
	} else if (key == "search" || key == "domain") {
	    getline(ss, tok);
	    searched = true;
	    domains(tok, key == "domain");
	} else if (key == "options") {
	    getline(ss, tok);
	    options(tok);
	}
    }
    if (!searched) {			// the host's own domain
	char buf[256];
	const char *dot;

	buf[sizeof (buf) - 1] = '\0';
	if (!gethostname(buf, sizeof (buf) - 1) && (dot = strchr(buf, '.'))
	    != nullptr && dot[1])
	    domains(dot + 1);
    }
    if (all.empty())			// no nameserver lines
	all.emplace_back(T("127.0.0.1"), (ushort)53, Sockaddr::UDP);
}

class Resolver::Mux: public DispatchTimer {
public:
    // stats the cache also updates for answers it stored from this server
    class Server: nocopy {
    public:
	explicit Server(const tstring &ip): cname(T("dns::cache(") + ip +
	    T(")")), qname(T("dns::query(") + ip + T(")")) {
	    ckey.hash = stringhash(cname);
	    qkey.hash = stringhash(qname);
	}

	void hit(void) {
	    hits.fetch_add(1, memory_order_relaxed);
	    dtiming.add(ckey, 0);
	}

	const tstring cname, qname;	// before the keys that view them
	strkey ckey{cname}, qkey{qname};
	atomic<uint> hits = 0;
    };

    struct ServerStats {
	bool active;
	double avgtime;			// seconds
	array<uint64_t, RTT_BUCKETS> durations;
	usec_t dursum;
	uint errors, hits, queries;
	array<uint, 16> rcodes;
	uint timeouts;
	string to;
    };

    Mux(Dispatcher &d, Cache &s, const tstring &sect, bool t);
    ~Mux() override { conns.clear(); }

    int query(const Query &q, ushort id);
    void refresh(const SysConfig &sys);
    void stats(vector<ServerStats> &out);

private:
    class Conn;
    class MuxReq;
    class TCPConn;
    class UDPConn;

    using PendingMap = unordered_map<ushort, MuxReq>;

    class Conn: public Server {
    public:
	Conn(Mux &m, const Sockaddr &a): Server(a.ip()), addr(a), mux(m) {}
	virtual ~Conn() = default;

	// close frees the sockets of an inactive server (mux lock held); the
	// Conn stays because cached answers still point at it
	virtual void close(void) {}
	virtual void open(void) {}
	virtual uint part(ushort) const { return 0; }

	// returns errno; new queries are sent without the mux lock
	virtual int query(const Query &q) = 0;
	virtual void reset(uint) {}

	const Sockaddr addr;
	Mux &mux;
	usec_t avgtime = 0, dursum = 0;
	array<uint64_t, RTT_BUCKETS> durations{};
	int errcount = 0, lasterr = 0;
	array<uint, 16> rcodes{};
	usec_t errtime = 0;
	uint errors = 0, queries = 0, timeouts = 0;
	bool active = true, closed = false, noedns = false;
    };

    class MuxReq {
    public:
	MuxReq(const Query &query, ushort id): q(query) { q.id(id); }

	int slot(const Conn *c) const {
	    // NOLINTNEXTLINE(llvm-qualified-auto,readability-qualified-auto)
	    const auto it = ranges::find(tried, c);

	    return it == tried.end() ? -1 : (int)(it - tried.begin());
	}
	// most recently used first; a new server replaces the oldest
	void use(Conn *c) {
	    // NOLINTNEXTLINE(llvm-qualified-auto,readability-qualified-auto)
	    auto it = ranges::find(tried, c);

	    if (it == tried.end())
		*(it = tried.end() - 1) = c;
	    ranges::rotate(tried.begin(), it, it + 1);
	}

	Query q;
	array<Conn *, 3> tried{};
	usec_t first = 0, last = 0;
	uint sent = 0;
    };

    // retransmit deadline of one send; stale once the request is answered
    struct Retry {
	friend auto operator <=>(const Retry &a, const Retry &b) {
	    return a.due <=> b.due;
	}

	usec_t due, first;			// first tells a reused id apart
	ushort id;
	uint sent;
    };

    // length prefixed messages; idle streams are written inline like UDP
    class TCPConn final: public Conn {
    public:
	TCPConn(Mux &m, const Sockaddr &a): Conn(m, a) { open(); }

	void close(void) override {
	    for (auto &s : socks)
		s.release()->erase();		// freed once its callbacks end
	    socks.clear();
	}
	void open(void) override {
	    for (uint u = 0; u < mux.socks; ++u)
		socks.push_back(make_unique<Sock>(*this, u));
	}
	// random IDs spread queries evenly over the streams
	uint part(ushort id) const override {
	    return id % (uint)socks.size();
	}
	int query(const Query &q) override {
	    socks[part(q.id())]->query(q);
	    return 0;
	}
	// a callback in flight at close() may still report a failure
	void reset(uint part) override {
	    if (part < socks.size())
		(*socks[part]).reset();
	}

    private:
	enum State { Closed, Connecting, Open };

	// lock guards the write side and is taken after the mux lock
	class Sock final: public DispatchClientSocket {
	public:
	    Sock(TCPConn &c, uint i): DispatchClientSocket(c.mux,
		Socket(SOCK_STREAM), DSP_NEVER), conn(c), idx(i) {}

	    void query(const Query &q);
	    void reset(void);

	protected:
	    void onConnect(void) override;

	private:
	    void fail(int e) { conn.mux.failConn(conn, e, idx); }
	    void run(void);

	    // kicks run on the socket's own callback so cancel() cannot race
	    DSP_DECLARE(Sock, kickDial) {
		cancel();
		connect(conn.addr, (ulong)(conn.mux.maxtime / 1000));
	    }
	    DSP_DECLARE(Sock, kickWrite) {
		cancel();
		run();
	    }
	    DSP_DECLARE(Sock, onReadable);

	    static constexpr uint RDSIZE = 4096;

	    bool busy = false;		// a callback is writing; else out empty
	    TCPConn &conn;
	    uint got = 0, wsent = 0;
	    vector<uchar> in, out, wbuf;	// wbuf: callback only
	    Lock lock;
	    State state = Closed;
	    const uint idx;
	};

	vector<unique_ptr<Sock>> socks;
    };

    class UDPConn final: public Conn {
    public:
	UDPConn(Mux &m, const Sockaddr &a): Conn(m, a) { open(); }

	void close(void) override {
	    for (auto &s : socks)
		s.release()->erase();		// freed once its callbacks end
	    socks.clear();
	}
	void open(void) override {
	    for (uint u = 0; u < mux.socks; ++u)
		socks.push_back(make_unique<Sock>(*this));
	}
	int query(const Query &q) override;

    private:
	// independent of the mux so replies are handled on any thread
	class Sock final: public DispatchIOSocket {
	public:
	    explicit Sock(UDPConn &c);

	private:
	    DSP_DECLARE(Sock, onReadable);

#ifdef MSG_WAITFORONE
	    static constexpr uint BATCH = 8;

	    uchar bufs[BATCH][MAXUDP];
#endif
	    UDPConn &conn;
	};

	atomic<uint> next = 0;
	vector<unique_ptr<Sock>> socks;
    };

    void adjustWeight(Conn &c, usec_t usec, const Query *q, int err = 0,
	usec_t now = 0);
    void failConn(Conn &c, int err, uint part = 0);
    void onReply(Conn &c, const uchar *p, uint n);
    Conn *pick(MuxReq &req, usec_t now, int &err);
    void sendError(Conn &c, int err);
    int sendQuery(MuxReq &req, usec_t now);

    // xorshift64*; lock held
    uint64_t random(void) {
	rng ^= rng >> 12;
	rng ^= rng << 25;
	rng ^= rng >> 27;
	return rng * 0x2545F4914F6CDD1DULL;
    }

    static bool usable(Conn &c, usec_t now, int &err);

    DSP_DECLARE(Mux, onTimeout);

    usec_t armed = 0;			// due time of the armed timer
    bool balance = true, randcase = true;
    vector<unique_ptr<Conn>> conns;
    Lock lock;
    usec_t maxtime = 15000000;
    uint nservers = 1;
    PendingMap pending;
    priority_queue<Retry, vector<Retry>, greater<>> retries;
    usec_t retransmit = 5000000;
    uint64_t rng;
    const tstring section;
    Cache &sink;
    const bool tcp;
    uint socks = 1;
};

// an answer stays queued for stale use until erase, then the node is freed
struct Resolver::Request::Entry {
    msec_t erase = 0;			// expiry queue key, 0 when not queued
    msec_t expires = 0;			// 0 without an answer
    uint hits = 0;			// left before the answer may prefetch
    ushort id = 0;
    bool inflight = true;
    msec_t prefetch = 0, recheck = 0;
    ResolverResponse resp;
    Resolver::Mux::Server *server = nullptr;
    msec_t stored = 0;
    Request *waiters = nullptr;
};

class Resolver::Cache: nocopy {
public:
    struct Stats {
	// cppcheck-suppress unusedStructMember
	uint cached, concurrent, denialhits, denials, evictions, misses;
	// cppcheck-suppress unusedStructMember
	uint pending, prefetches, rejects, requests, stalehits, successes;
	// cppcheck-suppress unusedStructMember
	uint successhits;
	vector<Mux::ServerStats> servers;
    };

    // other is checked for a complete answer before sending a query
    Cache(Lock &lk, Dispatcher &d, const tstring &sect, bool tcp, Cache
	*peer = nullptr): mux(d, *this, sect, tcp), lock(lk), other(peer),
	section(sect) {}

    Dispatcher &dispatcher(void) { return mux.dispatcher(); }
    ushort ednssize(void) const { return edns; }
    void query(Request &dr, const Query &q);
    void refresh(const SysConfig &sys);
    // want guards against an id reused after another path answered it
    void resolve(ushort id, const ResolverResponse &resp, Mux::Server
	*server = nullptr, const Request::Entry *want = nullptr);
    Stats stats(void);

private:
    using Entry = Request::Entry;

    class QHash {
    public:
	size_t operator ()(const Query &q) const { return q.hash(); }
    };

    using Map = unordered_map<Query, Entry, QHash>;
    using Node = Map::value_type;
    using Expiry = pair<msec_t, Node *>;

    Request *complete(Node &node, const ResolverResponse &resp,
	Mux::Server *server, ResolverResponse &out);
    bool drop(Entry &e);
    bool expire_top(void);
    uint lifetime(const ResolverResponse &resp) const;
    ushort newid(void);

    // NXDOMAIN or NODATA; errors are never cached
    static bool denial(const ResolverResponse &r) {
	return r.rcode() == 3 || !r.ancount();
    }
    static Request *detach(Entry &e);
    static void wait(Entry &e, Request &dr) {
	dr.entry = &e;
	dr.nextwaiter = e.waiters;
	e.waiters = &dr;
    }

    Mux mux;
    Map cache;
    // uncached lookups by id when caching is disabled
    unordered_map<ushort, Entry> direct;
    atomic<ushort> edns = 0;
    priority_queue<Expiry, vector<Expiry>, greater<>> expq;
    uint64_t idbits = 0;
    unordered_map<ushort, Node *> idmap;
    Lock &lock;
    random_device rd;		// unpredictable IDs resist spoofing
    uint idleft = 0, maxentries = 10000, maxstale = 86400, maxttl = 300;
    uint minttl = 0, negttl = 300, prefetchhits = 5;
    Cache *other = nullptr;
    bool prefetch = true, servestale = true;
    const tstring section;

    uint cached = 0, concurrent = 0, hits = 0, pending = 0, queries = 0;
    uint denialhits = 0, denials = 0, evictions = 0, prefetches = 0;
    uint rejects = 0, stalehits = 0;
};

class Resolver::Impl: nocopy {
public:
    using HostMap = unordered_map<string, vector<Sockaddr>, strhash,
	    equal_to<>>;
    using RevMap = unordered_map<tstring, string, strhash, equal_to<>>;
    using Stamp = array<uint64_t, 4>;	// inode, size, mtime and ctime

    // refreshes when a watched file changes and rescans local addresses
    class Reloader: public DispatchTimer {
    public:
	Reloader(Dispatcher &d, Resolver &r): DispatchTimer(d), resolver(r) {}

	DSP_DECLARE(Reloader, tick) {
	    Impl &im = *resolver.impl;
	    bool changed;

	    timeout(tick);
	    {
		const FastLocker lkr(im.rlock);

		changed = (!im.rcpath.empty() && stamp(im.rcpath) !=
		    im.rcstamp) || (!im.hostspath.empty() &&
		    stamp(im.hostspath) != im.hoststamp);
	    }
	    if (changed)
		resolver.refresh();
	    else
		im.scan();
	}

    private:
	Resolver &resolver;
    };

    Impl(Dispatcher &d, Resolver &r, const tstring &n): name(n),
	section(T("dns.resolver.") + n), tcp(lock, d, section, true), udp(lock,
	d, section, false, &tcp), reloader(d, r) {
	loopback.emplace_back(T("127.0.0.1"), Sockaddr::UDP);
	loopback.emplace_back(T("::1"), Sockaddr::UDP6);
    }

    // interface addresses for addrconfig and the host's own name
    void scan(void);
    // RFC 6724 destination order using sources from connected UDP probes
    void sort(vector<Sockaddr> &addrs);

    static void load_hosts(const tstring &path, HostMap &names, RevMap &addrs);
    static Stamp stamp(const tstring &path);

    // lookup state guarded by lock
    bool addrconfig = true, have4 = false, have6 = false;
    HostMap hostmap;
    string hostname, shortname;
    vector<Sockaddr> local, loopback;
    Lock lock;
    tstring name;
    uint ndots = 1;
    bool noaaaa = false, notld = false;
    RevMap revmap;
    vector<string> search;
    tstring section;
    Cache tcp, udp;
    atomic<bool> usevc = false;

    Lock plock;
    array<Socket, 2> probes{Socket(SOCK_DGRAM), Socket(SOCK_DGRAM)};

    // file state guarded by rlock, which serializes refresh()
    tstring hostspath, rcpath;
    Stamp hoststamp{}, rcstamp{};
    bool loaded = false;
    Lock rlock;
    SysConfig sys;
    Reloader reloader;			// last: its tick uses the rest

private:
    static uint policy(const in6_addr &a, uint &label);
    static uint scope(const in6_addr &a);
    static in6_addr v6addr(const Sockaddr &sa);
};

void Resolver::Impl::load_hosts(const tstring &path, HostMap &names, RevMap
    &addrs) {
    ifstream in(path.c_str());
    string line;

    while (getline(in, line)) {
	istringstream ss(line.substr(0, line.find('#')));
	string addr, nm;
	Sockaddr sa;

	if (!(ss >> addr) || !sa.ip(astringtotchar(addr)))
	    continue;
	while (ss >> nm) {
	    ranges::transform(nm, nm.begin(), ascii_fold<char>);
	    addrs.try_emplace(sa.ip(), nm);	// the first name is canonical
	    names[nm].push_back(sa);
	}
    }
}

// RFC 6724 2.1 default policy table, longest prefix first
uint Resolver::Impl::policy(const in6_addr &a, uint &label) {
    static constexpr struct {
	uchar prefix[4];
	uint bits, prec, label;
    } table[] = {
	{{0, 0, 0, 0}, 128, 50, 0}, {{0, 0, 0, 0}, 96, 35, 4},
	{{0, 0, 0, 0}, 96, 1, 3}, {{0x20, 0x01, 0, 0}, 32, 5, 5},
	{{0x20, 0x02}, 16, 30, 2}, {{0x3f, 0xfe}, 16, 1, 12},
	{{0xfe, 0xc0}, 10, 1, 11}, {{0xfc}, 7, 3, 13}, {{}, 0, 40, 1}
    };
    const uchar *b = a.s6_addr;

    for (const auto &p : table) {
	bool match;

	if (p.bits == 128)
	    match = IN6_IS_ADDR_LOOPBACK(&a);
	else if (p.bits == 96)
	    match = p.label == 4 ? IN6_IS_ADDR_V4MAPPED(&a) :
		!memcmp(b, in6addr_any.s6_addr, 12);	// NOSONAR
	else
	    match = !memcmp(b, p.prefix, p.bits / 8) && (p.bits % 8 == 0 ||
		!((b[p.bits / 8] ^ p.prefix[p.bits / 8]) & (0xff00 >>
		(p.bits % 8))));
	if (match) {
	    label = p.label;
	    return p.prec;
	}
    }
    label = 1;
    return 40;
}

void Resolver::Impl::scan(void) {
    vector<Sockaddr> addrs;
    bool v4 = false, v6 = false;
    char buf[256];
    string host, shrt;
    const auto add = [&](const sockaddr &s) {
	const Sockaddr sa(s);
	const uchar *b;

	if (sa.family() != AF_INET && sa.family() != AF_INET6)
	    return;
	b = ((const in6_addr *)sa)->s6_addr;
	if (sa.localhost() || (sa.ipv6() && b[0] == 0xfe && (b[1] & 0xc0) ==
	    0x80))			// link-local needs a scope
	    return;
	(sa.ipv6() ? v6 : v4) = true;
	addrs.push_back(sa);
    };

#ifdef _WIN32
    ULONG sz = 16384;
    vector<char> mem;
    ULONG rc;

    do {
	mem.resize(sz);
	rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST |
	    GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr,
	    (IP_ADAPTER_ADDRESSES *)mem.data(), &sz);
    } while (rc == ERROR_BUFFER_OVERFLOW);
    for (const auto *a = rc == NO_ERROR ? (const IP_ADAPTER_ADDRESSES *)
	mem.data() : nullptr; a; a = a->Next)
	if (a->OperStatus == IfOperStatusUp)
	    for (auto *u = a->FirstUnicastAddress; u; u = u->Next)
		add(*u->Address.lpSockaddr);
#else
    ifaddrs *ifa;

    if (!getifaddrs(&ifa)) {
	for (const ifaddrs *p = ifa; p; p = p->ifa_next)
	    if (p->ifa_addr && (p->ifa_flags & IFF_UP))
		add(*p->ifa_addr);
	freeifaddrs(ifa);
    }
#endif
    buf[sizeof (buf) - 1] = '\0';
    if (!gethostname(buf, sizeof (buf) - 1)) {
	host = buf;
	ranges::transform(host, host.begin(), ascii_fold<char>);
	shrt = host.substr(0, host.find('.'));
    }
    if (addrs.empty()) {		// nss-myhostname fallback
	addrs.emplace_back(T("127.0.0.2"), Sockaddr::UDP);
	addrs.emplace_back(T("::1"), Sockaddr::UDP6);
    }

    const FastLocker lkr(lock);

    have4 = v4;
    have6 = v6;
    local = std::move(addrs);
    hostname = std::move(host);
    shortname = std::move(shrt);
}

uint Resolver::Impl::scope(const in6_addr &a) {
    const uchar *b = a.s6_addr;

    if (b[0] == 0xff)				// multicast
	return b[1] & 0xfU;
    if (IN6_IS_ADDR_V4MAPPED(&a))
	return b[12] == 127 || (b[12] == 169 && b[13] == 254) ? 2 : 14;
    if (IN6_IS_ADDR_LOOPBACK(&a) || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80))
	return 2;
    return b[0] == 0xfe && (b[1] & 0xc0) == 0xc0 ? 5 : 14;
}

void Resolver::Impl::sort(vector<Sockaddr> &addrs) {
    struct Dest {
	uint label = 0, prec = 0, scope = 0;
	uint slabel = UINT_MAX, sscope = 0, prefix = 0;
	bool usable = false, v6 = false;
	const Sockaddr *sa = nullptr;
    };
    vector<Dest> dests;
    vector<Sockaddr> out;

    if (addrs.size() < 2)
	return;
    dests.reserve(addrs.size());
    {
	const FastLocker lkr(plock);

	for (const Sockaddr &sa : addrs) {
	    Dest &d = dests.emplace_back();
	    const in6_addr a = v6addr(sa);
	    Socket &s = probes[sa.ipv6() ? 1 : 0];
	    Sockaddr dst(sa), src;

	    d.prec = policy(a, d.label);
	    d.scope = scope(a);
	    d.v6 = sa.ipv6();
	    d.sa = &sa;
	    dst.port(9);
	    // macOS can't reconnect a connected UDP6 socket (EISCONN): reopen
	    if (((s.open() && s.connect(dst)) || (s.open(sa.family()) &&
		s.connect(dst))) && s.sockname(src)) {
		const in6_addr b = v6addr(src);
		uint n = 0;

		d.usable = true;
		policy(b, d.slabel);
		d.sscope = scope(b);
		while (d.v6 && n < 64 && !((a.s6_addr[n / 8] ^ b.s6_addr[n /
		    8]) & (0x80 >> (n % 8))))
		    ++n;
		d.prefix = n;
	    }
	}
    }
    ranges::stable_sort(dests, [](const Dest &a, const Dest &b) {
	if (a.usable != b.usable)		// rule 1
	    return a.usable;
	if ((a.scope == a.sscope) != (b.scope == b.sscope))	// 2
	    return a.scope == a.sscope;
	if ((a.label == a.slabel) != (b.label == b.slabel))	// 5
	    return a.label == a.slabel;
	if (a.prec != b.prec)			// 6
	    return a.prec > b.prec;
	if (a.scope != b.scope)			// 8
	    return a.scope < b.scope;
	return a.v6 && b.v6 && a.prefix > b.prefix;	// 9
    });
    out.reserve(addrs.size());
    for (const Dest &d : dests)
	out.push_back(*d.sa);
    addrs.swap(out);
}

Resolver::Impl::Stamp Resolver::Impl::stamp(const tstring &path) {
    struct stat st;

    if (path.empty() || tstat(path.c_str(), &st))
	return {};
    return {(uint64_t)st.st_ino, (uint64_t)st.st_size, (uint64_t)st.st_mtime,
	(uint64_t)st.st_ctime};
}

in6_addr Resolver::Impl::v6addr(const Sockaddr &sa) {
    in6_addr a{};

    if (sa.ipv6())
	return *(const in6_addr *)sa;
    a.s6_addr[10] = a.s6_addr[11] = 0xff;
    memcpy(a.s6_addr + 12, (const in_addr *)sa, 4);
    return a;
}

Resolver::Mux::Mux(Dispatcher &d, Cache &s, const tstring &sect,
    bool t): DispatchTimer(d), section(sect), sink(s), tcp(t) {
    random_device rd;

    rng = ((uint64_t)rd() << 32 | rd()) | 1;
}

int Resolver::Mux::query(const Query &q, ushort id) {
    Locker lkr(lock);
    MuxReq &req = pending.try_emplace(id, q, id).first->second;
    int err = ESRCH;
    Conn *c;

    if (randcase && !tcp)			// TCP resists off-path spoofing
	req.q.randcase(random());
    c = pick(req, uticks(), err);

    if (c) {
	const Query out(req.q);
	const usec_t first = req.first;
	const uint sent = req.sent;
	PendingMap::iterator it;

	lkr.unlock();
	if (!(err = c->query(out)))
	    return 0;
	lkr.lock();
	sendError(*c, err);
	// failConn may have resent it, or a reply freed the id for reuse
	if ((it = pending.find(id)) == pending.end() || it->second.sent !=
	    sent || it->second.first != first)
	    return 0;
	// UDP send() can report an earlier query's ICMP error
	if (!(err = sendQuery(it->second, uticks())))
	    return 0;
	pending.erase(it);
	return err;
    }
    pending.erase(id);
    return err;
}

void Resolver::Mux::refresh(const SysConfig &sys) {
    const Config &cfg = dspr.config();
    const tchar *sect = section.c_str();
    const double rt = cfg.get(T("retransmit"), (double)sys.timeout, sect);
    const double tmo = cfg.get(T("timeout"), (double)sys.timeout *
	sys.attempts, sect);
    const FastLocker lkr(lock);

    balance = cfg.get(T("balance"), true, sect);
    randcase = cfg.get(T("randomcase"), true, sect);
    retransmit = max((usec_t)(llong)max(rt * 1000000.0, 0.0),
	(usec_t)100000);
    maxtime = max((usec_t)(llong)max(tmo * 1000000.0, 0.0),
	2 * retransmit);
    socks = max(tcp ? cfg.get(T("tcpsockets"), 1U, sect) :
	cfg.get(T("udpsockets"), 1U, sect), 1U);
    for (const auto &c : conns) {
	c->active = false;
	c->noedns = false;
    }
    for (const Sockaddr &sa : sys.servers) {
	const auto it = ranges::find_if(conns, [&](const auto &c) {
	    return c->addr == sa;
	});

	if (it != conns.end()) {
	    if ((*it)->closed) {
		(*it)->open();
		(*it)->closed = false;
	    }
	    (*it)->active = true;
	} else if (tcp) {
	    conns.push_back(make_unique<TCPConn>(*this, sa));
	} else {
	    conns.push_back(make_unique<UDPConn>(*this, sa));
	}
    }
    nservers = max((uint)sys.servers.size(), 1U);
    // an inactive server's sockets go once no request awaits a reply from it
    for (const auto &c : conns) {
	if (c->active || c->closed || ranges::any_of(pending, [&c](const auto
	    &p) { return p.second.slot(c.get()) >= 0; }))
	    continue;
	c->close();
	c->closed = true;
    }
}

void Resolver::Mux::stats(vector<ServerStats> &out) {
    const FastLocker lkr(lock);

    for (const auto &c : conns)
	out.push_back({.active = c->active, .avgtime = (double)c->avgtime /
	    1e6, .durations = c->durations, .dursum = c->dursum,
	    .errors = c->errors, .hits = c->hits.load(memory_order_relaxed),
	    .queries = c->queries, .rcodes = c->rcodes,
	    .timeouts = c->timeouts, .to = tstringtoastring(c->addr.ipstr())});
}

void Resolver::Mux::TCPConn::Sock::onConnect(void) {
    int e = msg == DispatchTimeout ? ETIMEDOUT : error() ? (err() ? err() :
	ECONNRESET) : 0;

    if (!e && (e = getsockopt(SOL_SOCKET, SO_ERROR)) < 0)
	e = err();
    if (e) {
	fail(e);
	return;
    }
    nodelay(true);			// queries are written one at a time
    {
	const FastLocker lkr(lock);

	state = Open;
	got = 0;
    }
    run();
}

void Resolver::Mux::TCPConn::Sock::onReadable(void) {
    bool writing;

    if (msg == DispatchTimeout) {
	fail(ETIMEDOUT);
	return;
    }
    if (msg == DispatchWrite) {
	run();
	return;
    }
    if (in.empty())
	in.resize(RDSIZE);
    for (;;) {
	const int n = read(in.data() + got, (uint)in.size() - got);
	uint off = 0;

	if (!n)
	    break;
	if (n < 0) {
	    fail(err());
	    return;
	}
	got += (uint)n;
	while (got - off >= 2) {
	    uchar *p = in.data() + off;
	    const uint len = be16(p);
	    const size_t need = (size_t)len + 2;

	    if (got - off < need) {
		if (in.size() < need)
		    in.resize(need);
		break;
	    }
	    if (len >= HDRLEN) {
		p[4] &= 0xfd;			// TC never applies over TCP
		conn.mux.onReply(conn, p + 2, len);
	    }
	    off += len + 2;
	}
	if (off) {
	    got -= off;
	    memmove(in.data(), in.data() + off, got);
	}
	if (drained())
	    break;
    }
    {
	const FastLocker lkr(lock);

	writing = busy;
    }
    // a queued kick may have lost dcb to readable(), so write here
    if (writing)
	run();
    else
	readable(onReadable);
}

void Resolver::Mux::TCPConn::Sock::query(const Query &q) {
    uchar f[2 + Query::MAXSIZE];
    DispatchObjCB kick = nullptr;
    const uint n = q.size() + 2;

    f[0] = (uchar)(q.size() >> 8);
    f[1] = (uchar)q.size();
    memcpy(f + 2, q.data(), q.size());
    {
	const FastLocker lkr(lock);
	int sent = 0;

	// inline writes stay locked to fence other writers and reset()'s close
	if (state == Open && !busy) {
	    if ((sent = write(f, n)) == (int)n)
		return;
	    busy = true;
	    kick = kickWrite;
	} else if (state == Closed) {
	    busy = true;
	    state = Connecting;
	    kick = kickDial;
	}
	out.insert(out.end(), f + max(sent, 0), f + n);
    }
    if (kick)
	ready(kick);
}

void Resolver::Mux::TCPConn::Sock::reset(void) {
    const FastLocker lkr(lock);

    out.clear();
    wbuf.clear();
    busy = false;
    got = wsent = 0;
    state = Closed;
    close();
}

void Resolver::Mux::TCPConn::Sock::run(void) {
    const auto refill = [this](bool idle) {
	const FastLocker lkr(lock);

	if (out.empty()) {
	    busy = busy && !idle;
	    return false;
	}
	wbuf.swap(out);
	return true;
    };

    for (;;) {
	int n = 1;

	while (wsent < wbuf.size() && (n = write(wbuf.data() + wsent,
	    (uint)wbuf.size() - wsent)) > 0)
	    wsent += (uint)n;
	if (n < 0) {
	    fail(err() ? err() : ECONNRESET);
	    return;
	} else if (wsent < wbuf.size()) {
	    rwable(onReadable);
	    return;
	}
	wbuf.clear();
	wsent = 0;
	if (refill(false))
	    continue;
	readable(onReadable);		// busy: no query can race dcb
	if (!refill(true))
	    return;
    }
}

int Resolver::Mux::UDPConn::query(const Query &q) {
    const uint u = next.fetch_add(1, memory_order_relaxed) %
	(uint)socks.size();
    int err;

    if (send(socks[u]->fd(), (const char *)q.data(), (SOCK_SIZE_T)q.size(),
	0) >= 0)
	return 0;
    err = sockerrno();
    if (blocked(err))				// dropped: retransmit covers
	return 0;
    return err == EDESTADDRREQ ? ECONNREFUSED : err;
}

Resolver::Mux::UDPConn::Sock::Sock(UDPConn &c): DispatchIOSocket(
    c.mux.dispatcher(), Socket(SOCK_DGRAM), DSP_NEVER), conn(c) {
    Sockaddr any(c.addr.ipv6() ? Sockaddr::UDP6 : Sockaddr::UDP4);

    if (!bind(any, false) || !movehigh() || !blocking(false) ||
	!connect(c.addr)) {
	dloge(Log::mod(T("dns")), Log::kv(T("host"), c.addr.ip()),
	    Log::error(errstr()));
	return;
    }
    readable(onReadable);
}

#ifdef MSG_WAITFORONE
// a short batch drains the socket; an error after some datagrams is
// returned by the next call
void Resolver::Mux::UDPConn::Sock::onReadable(void) {
    iovec iov[BATCH];
    mmsghdr hdr[BATCH] = {};
    int n;

    for (uint u = 0; u < BATCH; ++u) {
	iov[u].iov_base = bufs[u];
	iov[u].iov_len = sizeof (bufs[u]);
	hdr[u].msg_hdr.msg_iov = iov + u;
	hdr[u].msg_hdr.msg_iovlen = 1;
    }
    do {
	if ((n = recvmmsg(fd(), hdr, BATCH, MSG_DONTWAIT, nullptr)) < 0) {
	    const int err = sockerrno();

	    if (!::blocked(err))
		conn.mux.failConn(conn, err);
	    break;
	}
	for (uint u = 0; u < (uint)n; ++u)
	    if (!(hdr[u].msg_hdr.msg_flags & MSG_TRUNC))
		conn.mux.onReply(conn, bufs[u], hdr[u].msg_len);
    } while (n == (int)BATCH);
    rdrain = true;
    readable(onReadable);
}
#else
void Resolver::Mux::UDPConn::Sock::onReadable(void) {
    uchar buf[MAXUDP + 1];
    int n;

    // read() returns 0 for both an empty datagram and an empty queue
    while ((n = (int)recv(fd(), (char *)buf, (SOCK_SIZE_T)sizeof (buf), 0)) >=
	0)
	if (n < (int)sizeof (buf))
	    conn.mux.onReply(conn, buf, (uint)n);

    const int err = sockerrno();

    if (!::blocked(err))
	conn.mux.failConn(conn, err);
    readable(onReadable);
}
#endif

void Resolver::Mux::adjustWeight(Conn &c, usec_t usec, const Query *q,
    int err, usec_t now) {
    const Log::Level level = usec >= retransmit ? Log::Info : Log::Trace;

    if (err) {
	c.lasterr = err;
	if (c.errtime + ERR_TIME < now) {
	    c.errtime = now;
	    c.errcount = 1;
	} else {
	    ++c.errcount;
	}
	++c.errors;
    }
    usec = min(usec, retransmit);
    c.avgtime = (c.avgtime * (EWMA_DIV - 1) + usec) / EWMA_DIV;
    if (err)
	dlogl(level, Log::mod(T("dns")), Log::kv(T("host"), c.addr.ip()),
	    Log::error(err == EOF ? T("eof") : tstrerror(err)),
	    Log::kv(T("avgtime"), c.avgtime), Log::kv(T("qname"), q ?
	    q->name() : tstring()));
    else
	dlogl(level, Log::mod(T("dns")), Log::kv(T("host"), c.addr.ip()),
	    Log::duration(usec / 1000), Log::kv(T("avgtime"), c.avgtime),
	    Log::kv(T("qname"), q ? q->name() : tstring()));
}

// transport failure: retry everything sent over that part of c
void Resolver::Mux::failConn(Conn &c, int err, uint part) {
    vector<pair<ushort, int>> failed;
    vector<MuxReq *> mine;
    Locker lkr(lock);
    const usec_t now = uticks();

    c.reset(part);
    for (auto &[id, req] : pending)
	if (req.tried[0] == &c && c.part(id) == part)
	    mine.push_back(&req);
    if (!tcp || !mine.empty())			// idle TCP closes are normal
	adjustWeight(c, retransmit, nullptr, err, now);
    for (MuxReq *req : mine) {
	const int rv = sendQuery(*req, now);

	if (rv) {
	    const ushort id = req->q.id();

	    pending.erase(id);
	    failed.emplace_back(id, rv);
	}
    }
    lkr.unlock();
    for (const auto &[id, rv] : failed)
	sink.resolve(id, ResolverResponse(rv));
}

void Resolver::Mux::onReply(Conn &c, const uchar *p, uint n) {
    ushort id;
    PendingMap::iterator it;
    usec_t now, usec = 0;
    uint qsz;
    MuxReq *req;
    bool retry;
    int err, rv;
    Locker lkr(lock);

    if (n < HDRLEN || !(p[2] & 0x80))		// QR
	return;
    id = (ushort)be16(p);
    if ((it = pending.find(id)) == pending.end())
	return;
    req = &it->second;
    if (req->slot(&c) < 0)			// never asked this server
	return;
    if (n < req->q.qsize() || be16(p + 4) != 1 ||
	memcmp(req->q.data() + HDRLEN, p + HDRLEN, req->q.qsize() - HDRLEN)) {
	dlogt(Log::mod(T("dns")), Log::kv(T("drop"), T("question-mismatch")),
	    Log::kv(T("id"), id));
	return;
    }
    now = uticks();
    rv = p[3] & 0xf;
    ++c.rcodes[(uint)rv];
    if (req->q.opt() && (rv == 1 || rv == 4)) {	// FORMERR, NOTIMP
	c.noedns = true;
	if (!(rv = sendQuery(*req, now)))
	    return;
	pending.erase(it);
	lkr.unlock();
	sink.resolve(id, ResolverResponse(rv));
	return;
    }
    qsz = req->q.qsize();
    if (req->tried[0] == &c) {
	usec = now - req->last;
	// bucket k holds (125us << k, 250us << k]
	++c.durations[min<usec_t>(usec ? (usec_t)bit_width((usec - 1) / 250) :
	    0, RTT_BUCKETS - 1)];
	c.dursum += usec;
	adjustWeight(c, usec, &req->q);
    }
    // glibc tries the next server after SERVFAIL, NOTIMP or REFUSED
    retry = (rv == 2 || rv == 4 || rv == 5) && now - req->first < maxtime &&
	ranges::any_of(conns, [&](const auto &o) {
	    return req->slot(o.get()) < 0 && usable(*o, now, err);
	}) && !sendQuery(*req, now);
    if (!retry)
	pending.erase(it);
    lkr.unlock();
    if (usec)
	dtiming.add(c.qkey, usec);
    if (!retry)
	sink.resolve(id, ResolverResponse(p, n, qsz), &c);
}

void Resolver::Mux::onTimeout(void) {
    vector<pair<ushort, int>> failed;
    Locker lkr(lock);
    const usec_t now = uticks();

    armed = 0;
    while (!retries.empty()) {
	const Retry r = retries.top();
	const auto it = pending.find(r.id);
	const bool live = it != pending.end() && it->second.sent == r.sent &&
	    it->second.first == r.first;
	int rv = ETIMEDOUT;

	if (live && r.due > now)
	    break;
	retries.pop();
	if (!live)
	    continue;

	MuxReq &req = it->second;

	if (req.tried[0]) {
	    ++req.tried[0]->timeouts;
	    adjustWeight(*req.tried[0], retransmit, &req.q);
	}
	if (now - req.first < maxtime && (rv = sendQuery(req, now)) == 0)
	    continue;
	pending.erase(it);
	failed.emplace_back(r.id, rv);
    }
    if (!retries.empty()) {
	armed = retries.top().due;
	timeout(onTimeout, (ulong)((armed - now + 999) / 1000));
    }
    lkr.unlock();
    for (const auto &[id, rv] : failed)
	sink.resolve(id, ResolverResponse(rv));
}

// prefers servers this request hasn't used, weighted by speed
Resolver::Mux::Conn *Resolver::Mux::pick(MuxReq &req, usec_t now, int &err) {
    const auto factor = [](usec_t avgtime) {
	return 1.0 / (double)max<usec_t>(avgtime, 5000);
    };
    const auto stale = [this](const Retry &r) {
	const auto it = pending.find(r.id);

	return it == pending.end() || it->second.sent != r.sent ||
	    it->second.first != r.first;
    };
    Conn *lru = nullptr, *pick = nullptr;
    double total = 0.0;
    int lruslot = -1;
    uint round;
    usec_t wait;

    for (const auto &c : conns) {
	if (!usable(*c, now, err))
	    continue;
	const int s = req.slot(c.get());

	if (s < 0) {
	    total += factor(c->avgtime);
	} else if (s > lruslot) {
	    lruslot = s;
	    lru = c.get();
	}
    }
    if (total > 0.0) {
	double r = (double)(random() >> 11) * 0x1.0p-53 * total;

	for (const auto &c : conns) {
	    if (!usable(*c, now, err) || req.slot(c.get()) >= 0)
		continue;
	    pick = c.get();
	    if (!balance || (r -= factor(c->avgtime)) < 0.0)
		break;
	}
    } else {
	pick = lru;
    }
    if (!pick)
	return nullptr;
    req.use(pick);
    req.last = now;
    if (!req.sent++)
	req.first = now;
    req.q.opt(!pick->noedns);
    ++pick->queries;
    while (!retries.empty() && stale(retries.top()))
	retries.pop();
    // glibc backoff: each round over the servers doubles the wait
    round = (req.sent - 1) / nservers;
    wait = round ? max((retransmit << min(round, 8U)) / nservers,
	(usec_t)100000) : retransmit;
    retries.emplace(now + wait, req.first, req.q.id(), req.sent);
    if (!armed || now + wait < armed) {
	armed = now + wait;
	timeout(onTimeout, (ulong)((wait + 999) / 1000));
    }
    return pick;
}

void Resolver::Mux::sendError(Conn &c, int err) {
    c.lasterr = err;
    c.errtime = uticks();
    ++c.errors;
}

int Resolver::Mux::sendQuery(MuxReq &req, usec_t now) {
    int err = ESRCH;
    Conn *c = pick(req, now, err);

    if (!c)
	return err;
    if ((err = c->query(req.q)))
	sendError(*c, err);
    return err;
}

bool Resolver::Mux::usable(Conn &c, usec_t now, int &err) {
    if (!c.active)
	return false;
    if (c.errcount >= ERR_COUNT) {
	if (c.errtime + ERR_TIME >= now) {
	    err = c.lasterr;
	    return false;
	}
	c.errcount = 0;
    }
    return true;
}

void Resolver::Cache::query(Request &dr, const Query &q) {
    Locker lkr(lock);
    const msec_t now = mticks();
    Entry *e;
    const Entry *hit = nullptr;
    ushort id;
    Node *node = nullptr;
    const Entry *pre = nullptr;
    bool created = false;
    int rv;

    if (maxttl) {
	bool stale = false;

	while (!expq.empty() && expq.top().first <= now)
	    expire_top();

	auto [it, fresh] = cache.try_emplace(q);
	Entry &en = it->second;

	node = to_address(it);
	created = fresh;
	if (fresh) {
	    if (other && !other->cache.empty()) {
		const auto oit = other->cache.find(q);

		if (oit != other->cache.end() && oit->second.expires > now) {
		    hit = &oit->second;
		    cache.erase(it);
		}
	    }
	} else if (en.expires > now) {
	    hit = &en;
	    // refresh busy names in the TTL's last 10% so they never miss
	    if (en.hits)
		--en.hits;
	    if (!en.hits && prefetch && !en.inflight &&
		now >= en.prefetch && idmap.size() + direct.size() < 0xff00) {
		pre = &en;
		en.id = newid();
		en.inflight = true;
		idmap.emplace(en.id, to_address(it));
		++pending;
		++prefetches;
	    }
	} else if (en.expires && now < en.recheck) {
	    hit = &en;				// RFC 8767 failure recheck
	    stale = true;
	} else if (en.inflight) {
	    ++concurrent;
	    wait(en, dr);
	    return;
	}
	if (hit) {
	    // stored answers are immutable, so age a shared copy unlocked
	    const ResolverResponse resp(hit->resp);
	    const msec_t stored = hit->stored;
	    Mux::Server *server = hit->server;
	    const ushort pid = pre ? pre->id : 0;

	    ++hits;
	    if (denial(resp))
		++denialhits;
	    if (stale)
		++stalehits;
	    lkr.unlock();
	    server->hit();
	    dr.sendResponse(stale ? resp.aged(0, STALE_TTL) : resp.aged((uint)
		((now - stored) / 1000)));
	    if (pre && (rv = mux.query(q, pid)) != 0)
		resolve(pid, ResolverResponse(rv), nullptr, pre);
	    return;
	}
    }
    ++queries;
    if (idmap.size() + direct.size() >= 0xff00) {
	++rejects;
	if (created)
	    cache.erase(cache.find(node->first));
	lkr.unlock();
	dr.sendResponse(ResolverResponse(ENOBUFS));
	return;
    }
    id = newid();
    e = node ? &node->second : &direct[id];
    e->id = id;
    e->inflight = true;
    wait(*e, dr);
    if (node)
	idmap.emplace(id, node);
    ++pending;
    lkr.unlock();
    if ((rv = mux.query(q, id)))
	resolve(id, ResolverResponse(rv), nullptr, e);
}

void Resolver::Cache::refresh(const SysConfig &sys) {
    const Config &cfg = mux.dispatcher().config();
    const tchar *sect = section.c_str();
    Locker lkr(lock);

    edns = cfg.get(T("edns"), true, sect) ? (ushort)clamp(cfg.get(T("ednssize"),
	1232U, sect), 512U, MAXUDP) : (ushort)0;
    maxentries = max(cfg.get(T("cachesize"), 10000U, sect), 1U);
    maxttl = (uint)(llong)max(cfg.get(T("cachetime"), 5.0, sect) * 60.0,
	0.0);
    minttl = cfg.get(T("mincachetime"), 0U, sect);
    negttl = min(cfg.get(T("negcachetime"), 300U, sect), maxttl);
    prefetch = cfg.get(T("prefetch"), true, sect);
    prefetchhits = cfg.get(T("prefetchhits"), 5U, sect);
    servestale = cfg.get(T("servestale"), true, sect);
    maxstale = cfg.get(T("maxstale"), 86400U, sect);
    lkr.unlock();
    mux.refresh(sys);
}

Resolver::Cache::Stats Resolver::Cache::stats(void) {
    Stats st{cached, concurrent, denialhits, denials, evictions, queries,
	pending, prefetches, rejects, hits + concurrent + queries, stalehits,
	cached - denials, hits - denialhits, {}};

    mux.stats(st.servers);
    return st;
}

// failures keep a stale answer (RFC 8767) or a prefetched one still fresh
Resolver::Request *Resolver::Cache::complete(Node &node, const ResolverResponse
    &resp, Mux::Server *server, ResolverResponse &out) {
    Entry &e = node.second;
    const uint secs = lifetime(resp);
    Request *dr = detach(e);
    const msec_t now = mticks();

    e.inflight = false;
    if (secs) {
	const msec_t expires = now + (msec_t)secs * 1000;
	const msec_t erase = expires + (servestale ? (msec_t)maxstale * 1000 :
	    0);

	drop(e);
	e.resp = resp;
	e.server = server;
	e.stored = now;
	e.expires = expires;
	e.hits = max(prefetchhits, secs / PREFETCH_SECS);
	e.prefetch = expires - (msec_t)secs * 100;
	e.recheck = 0;
	++cached;
	if (denial(resp))
	    ++denials;
	if (!e.erase)				// a later key requeues lazily
	    expq.emplace(erase, &node);
	e.erase = erase;
	while (cached > maxentries)
	    if (expire_top())
		++evictions;
	return dr;
    }
    if (e.expires && now < e.expires)
	return dr;
    // RFC 8767 resolution failures: no reply, SERVFAIL or REFUSED
    if (e.expires && servestale && (resp.err() || resp.rcode() == 2 ||
	resp.rcode() == 5)) {
	out = e.resp.aged(0, STALE_TTL);
	e.recheck = now + STALE_RECHECK;
	for (const Request *w = dr; w; w = w->nextwaiter)
	    ++stalehits;
	return dr;
    }
    drop(e);
    if (!e.erase)
	cache.erase(cache.find(node.first));
    return dr;
}

bool Resolver::Cache::drop(Entry &e) {
    if (!e.expires)
	return false;
    if (denial(e.resp))
	--denials;
    --cached;
    e.expires = 0;
    e.resp = ResolverResponse();
    return true;
}

// returns whether an answer was dropped; inflight nodes stay for resolve()
bool Resolver::Cache::expire_top(void) {
    const auto [t, node] = expq.top();
    Entry &e = node->second;
    bool dropped;

    expq.pop();
    if (e.erase > t) {
	expq.emplace(e.erase, node);
	return false;
    }
    e.erase = 0;
    dropped = drop(e);
    if (!e.inflight)
	cache.erase(cache.find(node->first));
    return dropped;
}

// answers use their TTLs, NXDOMAIN and NODATA the SOA TTL/minimum (RFC 2308)
// errors, truncated or partial replies and zero TTLs are not cached
uint Resolver::Cache::lifetime(const ResolverResponse &resp) const {
    const int rc = resp.rcode();
    uint n = 0, t = UINT_MAX;
    // RFC 2181 8: a TTL with the top bit set means zero
    const auto ttl = [](uint v) { return v > INT32_MAX ? 0U : v; };

    if (resp.tc() || (rc != 0 && rc != 3))
	return 0;
    if (rc == 0) {
	for (const auto &rr : resp.answers()) {
	    t = min(t, ttl(rr.ttl));
	    ++n;
	}
	if (n != resp.ancount())
	    return 0;
    }
    for (const auto &rr : n ? ResolverResponse::Records() : resp.authority())
	if (rr.type == DNSType::SOA && rr.rdata.size() >= 22)
	    t = (min)({ t, ttl(rr.ttl),
		ttl(be32(rr.rdata.data() + rr.rdata.size() - 4)) });
    if (!t || t == UINT_MAX)
	return 0;
    return max(min(t, n ? maxttl : negttl), minttl);
}

ushort Resolver::Cache::newid(void) {
    ushort id;

    do {					// four IDs per random draw
	if (!idleft) {
	    idbits = (uint64_t)rd() << 32 | rd();
	    idleft = 4;
	}
	--idleft;
	id = (ushort)idbits;
	idbits >>= 16;
    } while (idmap.contains(id) || direct.contains(id));
    return id;
}

// cancel() waits until resolve() is done with each waiter
Resolver::Request *Resolver::Cache::detach(Entry &e) {
    Request *head = e.waiters;

    for (Request *dr = head; dr; dr = dr->nextwaiter) {
	dr->entry = nullptr;
	dr->delivering.fetch_add(1, memory_order_relaxed);
    }
    e.waiters = nullptr;
    return head;
}

// waiters are woken after unlocking so other lookups don't queue behind them
void Resolver::Cache::resolve(ushort id, const ResolverResponse &resp,
    Mux::Server *server, const Entry *want) {
    Locker lkr(lock);
    Request *dr = nullptr;
    ResolverResponse stale;		// set by complete() to replace resp

    if (const auto it = idmap.find(id); it != idmap.end()) {
	Node *node = it->second;

	if (want && want != &node->second)
	    return;
	idmap.erase(it);
	--pending;
	dr = complete(*node, resp, server, stale);
    } else if (const auto dit = direct.find(id); dit != direct.end()) {
	if (want && want != &dit->second)
	    return;
	--pending;
	dr = detach(dit->second);
	direct.erase(dit);
    }
    lkr.unlock();

    const ResolverResponse &out = stale.getBuf() ? stale : resp;

    while (dr) {
	Request *next = dr->nextwaiter;

	dr->nextwaiter = nullptr;
	dr->sendResponse(out);
	// cancel() may return and dr be freed once this reaches 0
	dr->delivering.fetch_sub(1, memory_order_release);
	dr = next;
    }
}

Resolver::Resolver() = default;

Resolver::~Resolver() = default;

Dispatcher &Resolver::dispatcher(void) const {
    return impl->udp.dispatcher();
}

void Resolver::init(Dispatcher &d, const tstring &name) {
    impl = make_unique<Impl>(d, *this, name);
}

// CoreDNS forward and cache names and labels
void Resolver::metrics(PrometheusWriter &w) {
    using S = Cache::Stats;
    using SS = Mux::ServerStats;
    static constexpr const char *protos[] = {"udp", "tcp"};
    const string name(tstringtoastring(impl->name));
    vector<S> st;
    const auto cache = [&](const PrometheusFamily &f, uint S::*m, bool gauge =
	false, const char *type = "") {
	for (size_t i = 0; i < st.size(); ++i) {
	    const PrometheusLabel l[] = {{"resolver", name},
		{"proto", protos[i]}, {"type", type}};
	    const PrometheusLabels ls(l, *type ? 3U : 2U);

	    if (gauge)
		w.gauge(f, st[i].*m, ls);
	    else
		w.counter(f, st[i].*m, ls);
	}
    };
    const auto servers = [&](auto fn) {
	for (size_t i = 0; i < st.size(); ++i) {
	    for (const SS &ss : st[i].servers) {
		const PrometheusLabel l[] = {{"resolver", name}, {"to", ss.to},
		    {"proto", protos[i]}};

		fn(ss, l);
	    }
	}
    };
    const auto server = [&]<class V>(const PrometheusFamily &f, V SS::*m) {
	servers([&w, &f, m](const SS &ss, const PrometheusLabel (&l)[3]) {
	    if constexpr (same_as<V, uint>)
		w.counter(f, ss.*m, l);
	    else
		w.gauge(f, ss.*m, l);
	});
    };

    {
	const FastLocker lkr(impl->lock);

	st.push_back(impl->udp.stats());
	st.push_back(impl->tcp.stats());
    }
    cache({"dns_cache_concurrent", "Lookups that joined an in-flight query"},
	&S::concurrent);
    cache({"dns_cache_entries", "Cached answers"}, &S::successes, true,
	"success");
    cache({"dns_cache_entries", "Cached answers"}, &S::denials, true,
	"denial");
    cache({"dns_cache_evictions", "Answers evicted to stay within cachesize"},
	&S::evictions);
    cache({"dns_cache_hits", "Answers served from the cache"},
	&S::successhits, false, "success");
    cache({"dns_cache_hits", "Answers served from the cache"},
	&S::denialhits, false, "denial");
    cache({"dns_cache_misses", "Lookups sent to a server"}, &S::misses);
    cache({"dns_cache_prefetch", "Answers refreshed before expiring"},
	&S::prefetches);
    cache({"dns_cache_served_stale", "Expired answers served while servers "
	"fail"}, &S::stalehits);
    cache({"dns_cache_requests", "Lookups"}, &S::requests);
    cache({"dns_forward_max_concurrent_rejects",
	"Lookups rejected with every query ID in use"}, &S::rejects);
    cache({"dns_forward_pending", "Queries awaiting a reply"}, &S::pending,
	true);
    server({"dns_forward_active", "Server is configured"}, &SS::active);
    server({"dns_forward_cache_hits", "Cache hits on answers from the server"},
	&SS::hits);
    server({"dns_forward_errors", "Server errors"}, &SS::errors);
    servers([&w](const SS &ss, const PrometheusLabel (&l)[3]) {
	w.histogram({"dns_forward_request_duration", "Server response time",
	    "seconds"}, RTT_BOUNDS, ss.durations, (double)ss.dursum / 1e6, l);
    });
    server({"dns_forward_requests", "Queries sent to the server"},
	&SS::queries);
    servers([&w](const SS &ss, const PrometheusLabel (&l)[3]) {
	for (uint r = 0; r < ss.rcodes.size(); ++r) {
	    const PrometheusLabel rl[] = {l[0], l[1], l[2], {"rcode",
		RCODES[r]}};

	    if (ss.rcodes[r])
		w.counter({"dns_forward_responses", "Server responses"},
		    ss.rcodes[r], rl);
	}
    });
    server({"dns_forward_response_time_average",
	"Weighted average server response time", "seconds"}, &SS::avgtime);
    server({"dns_forward_timeouts", "Server query timeouts"}, &SS::timeouts);
}

void Resolver::refresh(void) {
    Impl &im = *impl;
    const Config &cfg = im.udp.dispatcher().config();
    const tchar *sect = im.section.c_str();
#ifdef _WIN32
    const tchar *root = tgetenv(T("SystemRoot"));
    const tstring rc(cfg.get(T("resolvconf"), T(""), sect));
    const tstring hosts(cfg.get(T("hosts"), tstring(root ? root :
	T("C:\\Windows")) + T("\\System32\\drivers\\etc\\hosts"), sect));
#else
    const tstring rc(cfg.get(T("resolvconf"), T("/etc/resolv.conf"), sect));
    const tstring hosts(cfg.get(T("hosts"), T("/etc/hosts"), sect));
#endif
    const tstring ns(cfg.get(T("nameservers"), nullptr, sect));
    const uint reload = cfg.get(T("reload"), 5U, sect);
    const Impl::Stamp rcs(Impl::stamp(rc)), hs(Impl::stamp(hosts));
    Impl::HostMap hm;
    Impl::RevMap rm;
    bool newhosts;
    SysConfig sys;
    Locker rlkr(im.rlock);

    // no file means adapter servers that only an explicit refresh rereads
    if (!im.loaded || rc.empty() || rc != im.rcpath || rcs != im.rcstamp) {
	im.sys = SysConfig::load(rc);
	im.rcpath = rc;
	im.rcstamp = rcs;
    }
    sys = im.sys;
    newhosts = !im.loaded || hosts != im.hostspath || hs != im.hoststamp;
    if (newhosts) {
	if (!hosts.empty())
	    Impl::load_hosts(hosts, hm, rm);
	im.hostspath = hosts;
	im.hoststamp = hs;
    }
    im.loaded = true;
    if (!ns.empty()) {
	sys.servers.clear();
	SysConfig::split(ns, T(", \t"), [&sys](tstring_view tok) {
	    const tstring t(tok);
	    Sockaddr sa;

	    if (!sa.set(t.c_str(), Sockaddr::UDP)) {
		dlogw(Log::mod(T("dns")), Log::kv(T("nameserver"), t),
		    Log::error(T("invalid address")));
		return;
	    }
	    if (!sa.port())
		sa.port(53);
	    sys.servers.push_back(sa);
	});
    }
    if (cfg.exists(T("search"), sect))
	sys.domains(tstringtoastring(cfg.get(T("search"), nullptr, sect)));
    sys.ndots = min(cfg.get(T("ndots"), sys.ndots, sect), 15U);
    im.scan();

    Locker lkr(im.lock);

    im.addrconfig = cfg.get(T("addrconfig"), true, sect);
    if (newhosts) {
	im.hostmap = std::move(hm);
	im.revmap = std::move(rm);
    }
    im.ndots = sys.ndots;
    im.noaaaa = sys.noaaaa;
    im.notld = sys.notld;
    im.usevc.store(sys.usevc, memory_order_relaxed);
    im.search = std::move(sys.search);
    lkr.unlock();
    im.udp.refresh(sys);
    im.tcp.refresh(sys);
    if (reload)
	im.reloader.timeout(Impl::Reloader::tick, (msec_t)reload * 1000);
    else
	im.reloader.cancel();
}

string Resolver::domain_to_ace(string_view domain) {
    uint n;
    string s;
    uchar tmp[MAXWIRE + 1];

    switch (Query::wire_name(tmp, domain, n)) {
    case 0:
	s = domain;
	ranges::transform(s, s.begin(), ascii_fold<char>);
	return s;
    case 1:
	return {};
    default:
	s = idn(domain, true);
	return s.empty() || Query::wire_name(tmp, s, n) ? string() : s;
    }
}

string Resolver::normalize_domain(string_view domain) {
    const string ace(domain_to_ace(domain));

    return ace.contains("xn--") ? idn(ace, false) : ace;
}

#ifdef HAVE_IDN2
class Idn2Free {
public:
    void operator ()(void *p) const { idn2_free(p); }
};

string Resolver::idn(string_view domain, bool ace) {
    const string z(domain);
    char *p = nullptr;

    if (idn2_to_unicode_8z8z(z.c_str(), &p, 0) != IDN2_OK)
	return {};
    const unique_ptr<char, Idn2Free> uni(p);

    if (!ace || !*p)
	return uni.get();
    unique_ptr<uint8_t, Idn2Free> out;

    for (const int flags : {IDN2_NONTRANSITIONAL, IDN2_TRANSITIONAL}) {
	uint8_t *q = nullptr;
	const int rc = idn2_lookup_u8((const uint8_t *)p, &q, flags |
	    IDN2_NFC_INPUT);

	out.reset(q);
	if (rc == IDN2_OK)
	    return (const char *)out.get();
    }
    return {};
}
#elif defined(_WIN32)
string Resolver::idn(string_view d, bool ace) {
    wchar_t in[512], out[512];
    char res[1024];
    int n, m;

    if (d.size() >= std::size(in))
	return {};
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, d.data(),
	(int)d.size(), in, (int)std::size(in));
    if (n <= 0)
	return {};
    m = ace ? IdnToAscii(0, in, n, out, (int)std::size(out)) :
	IdnToUnicode(0, in, n, out, (int)std::size(out));
    if (m <= 0)
	return {};
    n = WideCharToMultiByte(CP_UTF8, 0, out, m, res, (int)sizeof (res),
	nullptr, nullptr);
    return n > 0 ? string(res, (size_t)n) : string();
}
#else
string Resolver::idn(string_view d, bool ace) {
    return ace ? string() : string(d);
}
#endif

void Resolver::Request::cancel(void) {
    uint spins = 1;

    {
	const FastLocker lkr(resolver.impl->lock);

	if (entry) {
	    Request **p = &entry->waiters;

	    while (*p != this)
		p = &(*p)->nextwaiter;
	    *p = nextwaiter;
	    nextwaiter = nullptr;
	    entry = nullptr;
	}
    }
    while (delivering.load(memory_order_acquire))
	spin_backoff(spins, SPIN_LIMIT);
    DispatchObj::cancel();
}

void Resolver::Request::query(DispatchCallback cb, ResolverResponse *out,
    DNSMode mode, string_view qname, DNSType qtype, DNSClass qclass,
    bool tcpfallback) {
    Resolver::Impl &im = *resolver.impl;
    Resolver::Query q;

    using enum DNSMode;
    if (im.usevc.load(memory_order_relaxed))
	mode = TCP;
    caller = cb;
    o_resp = out;
    fallback = tcpfallback && mode == UDP;
    if (!q.set(qname, qtype, qclass, im.udp.ednssize())) {
	*out = ResolverResponse(EINVAL);
	cb.ready();
	return;
    }
    (mode == TCP ? im.tcp : im.udp).query(*this, q);
}

void Resolver::Request::sendResponse(const ResolverResponse &resp) {
    *o_resp = resp;
    if (fallback && resp.tc() && resp.qend())
	ready(tcpquery);
    else
	caller.ready();
}

void Resolver::Request::tcpquery(void) {
    Resolver::Impl &im = *resolver.impl;
    const uint qe = o_resp->qend();
    Resolver::Query q;

    fallback = false;
    q.set(o_resp->getBuf() + HDRLEN, qe - HDRLEN, im.udp.ednssize());
    im.tcp.query(*this, q);
}

void Resolver::Addr::cancel(void) {
    for (Leg &leg : legs) {
	leg.dr.cancel();
	leg.cancel();
    }
    DispatchObj::cancel();
}

void Resolver::Addr::lookup(DispatchCallback cb, string_view name, ushort p) {
    string key;
    Sockaddr sa;

    caller = cb;
    host.assign(name);
    port = p;
    idx = invalid = 0;
    servfail = false;
    addrs.clear();
    names.clear();
    if (host.empty()) {
	finish(EINVAL);
	return;
    }
    if (host.size() < 64 && sa.ip(astringtotchar(host))) {
	addrs.push_back(sa);
	finish(0);
	return;
    }
    key = host;
    ranges::transform(key, key.begin(), ascii_fold<char>);
    if (key.size() > 1 && key.back() == '.')
	key.pop_back();
    {
	Resolver::Impl &im = *resolver.impl;
	const FastLocker lkr(im.lock);
	const auto it = im.hostmap.find(key);
	const bool v4 = !im.addrconfig || im.have4;
	const bool v6 = !im.noaaaa && (!im.addrconfig || im.have6);

	if (it != im.hostmap.end()) {
	    addrs = it->second;
	} else if (key == "localhost" || key.ends_with(".localhost")) {
	    addrs = im.loopback;		// RFC 6761 6.3
	} else if (!im.hostname.empty() && (key == im.hostname || key ==
	    im.shortname)) {
	    addrs = im.local;
	} else if (host.back() == '.') {
	    names.push_back(host);
	} else {
	    const uint dots = (uint)ranges::count(host, '.');
	    const bool absolute = dots >= im.ndots;
	    const bool asis = dots || !im.notld;

	    if (absolute && asis)
		names.push_back(host);
	    for (const string &s : im.search)
		names.push_back(host + '.' + s);
	    if (!absolute && asis)
		names.push_back(host);
	}
	legs[0].active = v4 || !v6;
	legs[1].active = v6;
    }
    if (!addrs.empty())
	finish(0);
    else if (names.empty())
	finish(ENOENT);
    else
	send();
}

void Resolver::Addr::answered(void) {
    uint n = 0;

    for (const Leg &leg : legs) {
	if (leg.active && !leg.finished)
	    return;
    }
    for (const Leg &leg : legs) {
	if (leg.active)
	    n += collect(leg);
    }
    if (n) {
	finish(0);
	return;
    }
    for (const Leg &leg : legs) {
	const ResolverResponse &r = leg.resp;

	if (!leg.active)
	    continue;
	if (r.err() == EINVAL) {	// a search suffix made it too long
	    ++invalid;
	    break;
	}
	if (r.rcode() == 2) {		// glibc tries the next name
	    servfail = true;
	    break;
	}
	if (r.err() || (r.rcode() != 0 && r.rcode() != 3) || (!r.rcode() &&
	    (uint)ranges::distance(r.answers()) != r.ancount())) {
	    finish(r.err() ? r.err() : EIO);
	    return;
	}
    }
    if (++idx < names.size())
	send();
    else
	finish(servfail ? EAGAIN : invalid == names.size() ? EINVAL : ENOENT);
}

uint Resolver::Addr::collect(const Leg &leg) {
    const ResolverResponse &r = leg.resp;
    const uint len = leg.type == DNSType::A ? 4 : 16;
    uint n = 0;
    string nm, owner, target;
    Sockaddr sa;

    if (!r.qend() || !r.name(r.getBuf() + HDRLEN, owner))
	return 0;
    for (uint hops = 0; hops < 16; ++hops) {
	target.clear();
	for (const auto &rr : r.answers()) {
	    if (!r.name(r.getBuf() + rr.name, nm) || nm != owner)
		continue;
	    if (rr.type == leg.type && rr.rdata.size() == len &&
		sa.ip(rr.rdata)) {
		addrs.push_back(sa);
		++n;
	    } else if (rr.type == DNSType::CNAME && target.empty()) {
		r.name(rr.rdata.data(), target);
	    }
	}
	if (n || target.empty())
	    break;
	owner.swap(target);
    }
    return n;
}

void Resolver::Addr::finish(int e) {
    if (!e) {
	const tstring &th(astringtotstring(host));

	resolver.impl->sort(addrs);
	for (Sockaddr &sa : addrs) {
	    sa.port(port);
	    sa.requestedhost(th);
	}
    }
    result = e;
    caller.ready();
}

void Resolver::Addr::send(void) {
    // the last query can finish the lookup and the callback start another
    const bool active[] = { legs[0].active, legs[1].active };

    // a cached answer can complete the first leg before the second starts
    for (Leg &leg : legs) {
	leg.finished = false;
	leg.resp = ResolverResponse();
    }
    for (size_t i = 0; i < legs.size(); ++i) {
	if (active[i])
	    legs[i].dr.query({ legs[i], Leg::done }, &legs[i].resp,
		DNSMode::UDP, names[idx], legs[i].type, DNSClass::INTERNET, true);
    }
}

void Resolver::MX::cancel(void) {
    dr.cancel();
    DispatchObj::cancel();
}

void Resolver::MX::done(void) {
    struct Pref {
	uint pref, rnd;
	string host;
    };
    vector<Pref> mxs;
    string nm, owner;
    minstd_rand rng((uint)uticks());

    if (resp.err())
	result = resp.err();
    else if (resp.rcode() == 2)
	result = EAGAIN;
    else if (resp.rcode() == 3)
	result = ENOENT;
    else if (resp.rcode() || !resp.qend() || !resp.name(resp.getBuf() +
	HDRLEN, owner))
	result = EIO;
    if (result) {
	caller.ready();
	return;
    }
    for (const auto &rr : resp.answers()) {	// CNAMEs precede their targets
	if (!resp.name(resp.getBuf() + rr.name, nm) || nm != owner)
	    continue;
	if (rr.type == DNSType::CNAME) {
	    if (resp.name(rr.rdata.data(), nm))
		owner.swap(nm);
	} else if (rr.type == DNSType::MX && rr.rdata.size() > 2 &&
	    resp.name(rr.rdata.data() + 2, nm)) {
	    mxs.emplace_back(be16(rr.rdata.data()), (uint)rng(), nm);
	}
    }
    if (mxs.size() == 1 && mxs[0].host.empty()) {
	result = ENODATA;
    } else if (mxs.empty()) {
	hostv.push_back(domain);
    } else {
	ranges::sort(mxs, [](const Pref &a, const Pref &b) {
	    return a.pref != b.pref ? a.pref < b.pref : a.rnd < b.rnd;
	});
	for (Pref &mx : mxs) {
	    if (!mx.host.empty())
		hostv.push_back(std::move(mx.host));
	}
    }
    caller.ready();
}

void Resolver::MX::lookup(DispatchCallback cb, string_view dom) {
    caller = cb;
    hostv.clear();
    result = 0;
    domain.assign(dom);
    ranges::transform(domain, domain.begin(), ascii_fold<char>);
    if (domain.size() > 1 && domain.back() == '.')
	domain.pop_back();
    dr.query({ *this, done }, &resp, DNSMode::UDP, domain, DNSType::MX,
	DNSClass::INTERNET, true);
}

void Resolver::Name::cancel(void) {
    dr.cancel();
    DispatchObj::cancel();
}

void Resolver::Name::done(void) {
    if (resp.err())
	result = resp.err();
    else if (resp.rcode() == 2)
	result = EAGAIN;
    else if (resp.rcode() && resp.rcode() != 3)
	result = EIO;
    if (!result && !resp.rcode()) {
	string nm, owner(qname);

	for (const auto &rr : resp.answers()) {	// RFC 2317 CNAMEs first
	    if (!resp.name(resp.getBuf() + rr.name, nm) || nm != owner)
		continue;
	    if (rr.type == DNSType::CNAME) {
		if (resp.name(rr.rdata.data(), nm))
		    owner.swap(nm);
	    } else if (rr.type == DNSType::PTR && resp.name(rr.rdata.data(),
		nm) && !nm.empty()) {
		host = std::move(nm);
		break;
	    }
	}
    }
    if (!result && host.empty())
	result = ENOENT;
    caller.ready();
}

void Resolver::Name::lookup(DispatchCallback cb, const Sockaddr &in) {
    static constexpr char hex[] = "0123456789abcdef";
    Sockaddr addr(in);
    in_addr a4;

    if (addr.v4addr(&a4))			// glibc maps to in-addr.arpa
	addr.ip(span((const uchar *)&a4, sizeof (a4)));
    caller = cb;
    host.clear();
    result = 0;
    if (!addr.ipv4() && !addr.ipv6()) {
	result = EINVAL;
	cb.ready();
	return;
    }
    {
	Resolver::Impl &im = *resolver.impl;
	const tstring ip(addr.ip());
	const FastLocker lkr(im.lock);
	const auto it = im.revmap.find(ip);

	if (it != im.revmap.end())
	    host = it->second;
    }
    if (!host.empty()) {
	cb.ready();
	return;
    }
    qname.clear();
    if (addr.ipv6()) {
	const uchar *b = ((const in6_addr *)addr)->s6_addr;

	for (uint i = 16; i--; ) {
	    qname += hex[b[i] & 0xf];
	    qname += '.';
	    qname += hex[b[i] >> 4];
	    qname += '.';
	}
	qname += "ip6.arpa";
    } else {
	const auto *b = (const uchar *)(const in_addr *)addr;

	for (uint i = 4; i--; )
	    format_to(back_inserter(qname), "{}.", b[i]);
	qname += "in-addr.arpa";
    }
    dr.query({ *this, done }, &resp, DNSMode::UDP, qname, DNSType::PTR,
	DNSClass::INTERNET, true);
}
