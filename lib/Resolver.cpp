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
#ifdef HAVE_IDN2
#include <idn2.h>
#endif
#ifdef _WIN32
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "normaliz.lib")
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
static constexpr uint MAXWIRE = 255;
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
static constexpr uint MAXUDP = 4096;
static constexpr uint OPTLEN = 11;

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

ResolverResponse ResolverResponse::aged(uint secs) const {
    ResolverResponse r;
    auto p = make_shared_for_overwrite<uchar[]>(len);
    uchar *b = p.get();
    uint off = qend();

    memcpy(b, buf.get(), len);
    for (uint n = ancount() + nscount() + be16(b + 10); off && n; --n) {
	const uint t = skip_name(b, len, off);

	if (!(off = rr_end(b, len, off)))
	    break;
	if (be16(b + t) != 41) {		// OPT TTL holds flags
	    const uint ttl = be32(b + t + 4);
	    const uint v = ttl > secs ? ttl - secs : 0;

	    b[t + 4] = (uchar)(v >> 24);
	    b[t + 5] = (uchar)(v >> 16);
	    b[t + 6] = (uchar)(v >> 8);
	    b[t + 7] = (uchar)v;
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

    for (uint n = ancount(); off && n; --n)
	off = rr_end(buf.get(), len, off);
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
		if (string_view(R"("';\@$.)").contains((char)ch))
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
    rec.type = (DNSType)be16(b + toff);
    rec.dnsclass = (DNSClass)be16(b + toff + 2);
    rec.ttl = be32(b + toff + 4);
    rec.rdata = span<const uchar>(b + toff + 10, rdlen);
    return toff + 10 + rdlen;
}

// offset after the resource record starting at off, or 0 if malformed
uint ResolverResponse::rr_end(const uchar *b, uint len, uint off) {
    off = skip_name(b, len, off);
    if (!off || off + 10 > len)
	return 0;
    off += 10 + be16(b + off + 8);
    return off <= len ? off : 0;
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

    // cppcheck-suppress uninitMemberVarPrivate
    uchar buf[MAXSIZE];
    ushort len = 0, optsz = 0, qlen = 0;
};

tstring Resolver::Query::name(void) const {
    string s;

    for (const uchar *p = buf + HDRLEN; *p; p += *p + 1) {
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
    memset(buf, 0, HDRLEN);
    buf[2] = 0x01;				// RD
    buf[5] = 1;					// QDCOUNT
    optsz = optsize;
    qlen = (ushort)qsz;
    if (optsize) {
	uchar *p = buf + qlen;

	memset(p, 0, OPTLEN);
	p[2] = 41;				// OPT
	p[3] = (uchar)(optsize >> 8);		// UDP payload size
	p[4] = (uchar)optsize;
    }
    opt(true);
}

class Resolver::SysConfig {
public:
    static SysConfig load(void);

    vector<Sockaddr> servers;
    vector<string> search;
    uint attempts = 3, ndots = 1, timeout = 5;
};

Resolver::SysConfig Resolver::SysConfig::load(void) {
    SysConfig sys;
    vector<Sockaddr> all;

#ifdef _WIN32
    ULONG sz = 16384;
    vector<char> mem;
    ULONG rc;

    do {
	mem.resize(sz);
	rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_UNICAST |
	    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
	    (IP_ADAPTER_ADDRESSES *)mem.data(), &sz);
    } while (rc == ERROR_BUFFER_OVERFLOW);
    if (rc == NO_ERROR) {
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
#else
    ifstream in("/etc/resolv.conf");
    string line;

    while (getline(in, line)) {
	istringstream ss(line);
	string key, tok;

	ss >> key;
	if (key == "nameserver") {
	    Sockaddr sa;

	    ss >> tok;
	    tok.resize(min(tok.find('%'), tok.size()));
	    const tstring &ts(astringtotstring(tok));

	    if (sa.set(ts.c_str(), Sockaddr::UDP)) {
		if (!sa.port())
		    sa.port(53);
		all.push_back(sa);
	    }
	} else if (key == "search" || key == "domain") {
	    sys.search.clear();
	    while (ss >> tok) {
		ranges::transform(tok, tok.begin(), ascii_fold<char>);
		sys.search.push_back(tok);
	    }
	    if (key == "domain" && sys.search.size() > 1)
		sys.search.resize(1);
	} else if (key == "options") {
	    while (ss >> tok) {
		const size_t c = tok.find(':');
		const uint v = c == string::npos ? 0 :
		    (uint)strtoul(tok.c_str() + c + 1, nullptr, 10);

		if (!v)
		    continue;
		if (tok.starts_with("timeout:"))
		    sys.timeout = v;
		else if (tok.starts_with("attempts:"))
		    sys.attempts = v;
		else if (tok.starts_with("ndots:"))
		    sys.ndots = v;
	    }
	}
    }
#endif
    // a local caching nameserver is used only when it is the sole server
    for (const Sockaddr &sa : all)
	if (!sa.localhost())
	    sys.servers.push_back(sa);
    if (sys.servers.empty())
	sys.servers = std::move(all);
    return sys;
}

class Resolver::Mux: public DispatchTimer {
public:
    // stats the cache also updates for answers it stored from this server
    class Server: nocopy {
    public:
	explicit Server(const tstring &ip): ckey(T("dns::cache(") + ip +
	    T(")")), qkey(T("dns::query(") + ip + T(")")) {}

	void hit(void) {
	    hits.fetch_add(1, memory_order_relaxed);
	    dtiming.add(ckey, 0);
	}

	const tstring ckey, qkey;
	atomic<uint> hits = 0;
    };

    struct ServerStats {
	bool active;
	double avgtime;			// seconds
	array<ulong, RTT_BUCKETS> durations;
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

	virtual uint part(ushort) const { return 0; }

	// returns errno; new queries are sent without the mux lock
	virtual int query(const Query &q) = 0;
	virtual void reset(uint) {}

	const Sockaddr addr;
	Mux &mux;
	usec_t avgtime = 0, dursum = 0;
	array<ulong, RTT_BUCKETS> durations{};
	int errcount = 0, lasterr = 0;
	array<uint, 16> rcodes{};
	usec_t errtime = 0;
	uint errors = 0, queries = 0, timeouts = 0;
	bool active = true, noedns = false;
    };

    class MuxReq {
    public:
	MuxReq(const Query &query, ushort id): q(query) { q.id(id); }

	int slot(const Conn *c) const {
	    for (uint i = 0; i < std::size(tried); ++i)
		if (tried[i] == c)
		    return (int)i;
	    return -1;
	}
	void use(Conn *c) {
	    int i = slot(c);

	    if (i < 0)
		i = (int)std::size(tried) - 1;
	    for (; i > 0; --i)
		tried[i] = tried[i - 1];
	    tried[0] = c;
	}

	Query q;
	Conn *tried[3] = {};
	usec_t first = 0, last = 0;
	uint sent = 0;
    };

    // retransmit deadline of one send; stale once the request is answered
    struct Retry {
	usec_t due;
	ushort id;
	uint sent;
    };

    // length prefixed messages; idle streams are written inline like UDP
    class TCPConn final: public Conn {
    public:
	TCPConn(Mux &m, const Sockaddr &a): Conn(m, a) {
	    for (uint u = 0; u < m.socks; ++u)
		socks.emplace_back(new Sock(*this, u));
	}

	// random IDs spread queries evenly over the streams
	uint part(ushort id) const override {
	    return id % (uint)socks.size();
	}
	int query(const Query &q) override {
	    socks[part(q.id())]->query(q);
	    return 0;
	}
	void reset(uint part) override { (*socks[part]).reset(); }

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
	UDPConn(Mux &m, const Sockaddr &a): Conn(m, a) {
	    for (uint u = 0; u < m.socks; ++u)
		socks.emplace_back(new Sock(*this));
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

    bool stale(const Retry &r) const {
	const auto it = pending.find(r.id);

	return it == pending.end() || it->second.sent != r.sent;
    }

    void adjustWeight(Conn &c, usec_t usec, const Query *q, int err = 0,
	usec_t now = 0);
    void failConn(Conn &c, int err, uint part = 0);
    void onReply(Conn &c, const uchar *p, uint n);
    Conn *pick(MuxReq &req, usec_t now, int &err);
    void sendError(Conn &c, int err);
    int sendQuery(MuxReq &req, usec_t now);

    static double factor(usec_t avgtime) {
	return 1.0 / (double)max<usec_t>(avgtime, 5000);
    }
    static bool usable(Conn &c, usec_t now, int &err);

    DSP_DECLARE(Mux, onTimeout);

    bool armed = false, balance = true;
    vector<unique_ptr<Conn>> conns;
    Lock lock;
    usec_t maxtime = 15000000;
    PendingMap pending;
    deque<Retry> retries;
    usec_t retransmit = 5000000;
    uint64_t rng;
    const tstring section;
    Cache &sink;
    const bool tcp;
    uint socks = 1;
};

struct DispatchResolv::Entry {
    msec_t expires = 0;
    ushort id = 0;
    bool pending = true;
    ResolverResponse resp;
    Resolver::Mux::Server *server = nullptr;
    msec_t stored = 0;
    DispatchResolv *waiters = nullptr;
};

class Resolver::Cache: nocopy {
public:
    struct Stats {
	// cppcheck-suppress unusedStructMember
	uint cached, concurrent, denialhits, denials, evictions, misses;
	// cppcheck-suppress unusedStructMember
	uint pending, rejects, requests, successes, successhits;
	vector<Mux::ServerStats> servers;
    };

    Cache(Lock &lk, Dispatcher &d, const tstring &sect, bool tcp):
	mux(d, *this, sect, tcp), lock(lk), section(sect) {}

    ushort ednssize(void) const { return edns; }
    void onError(ushort id, int err) { onResponse(id, ResolverResponse(err)); }
    void onResponse(ushort id, const ResolverResponse &resp,
	Mux::Server *server = nullptr) {
	resolve(id, resp, nullptr, server);
    }
    void query(DispatchResolv &dr, const Query &q);
    void refresh(const SysConfig &sys);
    Stats stats(void);

    Mux mux;
    // checked for a complete answer before sending a query
    Cache *other = nullptr;

private:
    using Entry = DispatchResolv::Entry;

    class QHash {
    public:
	size_t operator ()(const Query &q) const { return q.hash(); }
    };

    using Map = unordered_map<Query, Entry, QHash>;
    using Node = Map::value_type;
    using Expiry = pair<msec_t, Node *>;

    DispatchResolv *complete(Node &node, const ResolverResponse &resp,
	Mux::Server *server);
    void expire_top(void);
    uint lifetime(const ResolverResponse &resp) const;
    ushort newid(void);
    void resolve(ushort id, const ResolverResponse &resp, const Entry *want =
	nullptr, Mux::Server *server = nullptr);

    static ResolverResponse aged(const Entry &e, msec_t now) {
	const uint secs = (uint)((now - e.stored) / 1000);

	return secs ? e.resp.aged(secs) : e.resp;
    }
    static void deliver(DispatchResolv *dr, const ResolverResponse &resp);
    // NXDOMAIN or NODATA; errors are never cached
    static bool denial(const ResolverResponse &r) {
	return r.rcode() == 3 || !r.ancount();
    }
    static DispatchResolv *detach(Entry &e);
    static void wait(Entry &e, DispatchResolv &dr) {
	dr.entry = &e;
	dr.nextwaiter = e.waiters;
	e.waiters = &dr;
    }

    Map cache;
    // uncached lookups by id when caching is disabled
    unordered_map<ushort, Entry> direct;
    atomic<ushort> edns = 0;
    priority_queue<Expiry, vector<Expiry>, greater<>> expq;
    uint64_t idbits = 0;
    unordered_map<ushort, Node *> idmap;
    Lock &lock;
    uint idleft = 0, maxentries = 10000, maxttl = 300, minttl = 0;
    uint negttl = 300;
    random_device rd;
    const tstring &section;

    uint cached = 0, concurrent = 0, hits = 0, pending = 0, queries = 0;
    uint denialhits = 0, denials = 0, evictions = 0, rejects = 0;
};

class Resolver::Impl: nocopy {
public:
    using HostMap = unordered_map<string, vector<Sockaddr>, strhash,
	    equal_to<>>;

    Impl(Dispatcher &d, const tstring &n): name(n), section(T("dns.resolver.") +
	n), tcp(lock, d, section, true), udp(lock, d, section, false) {
	udp.other = &tcp;
    }

    static HostMap load_hosts(const tstring &path);
    template<class F>
    static void split(tstring_view s, const tchar *delims, F fn) {
	size_t b = 0;

	while ((b = s.find_first_not_of(delims, b)) != tstring_view::npos) {
	    const size_t e = s.find_first_of(delims, b);

	    fn(s.substr(b, e == tstring_view::npos ? e : e - b));
	    if (e == tstring_view::npos)
		break;
	    b = e;
	}
    }

    HostMap hostmap;
    Lock lock;
    tstring name;
    uint ndots = 1;
    vector<string> search;
    tstring section;
    Cache tcp, udp;
};

Resolver::Impl::HostMap Resolver::Impl::load_hosts(const tstring &path) {
    HostMap map;
    ifstream in(path.c_str());
    string line;

    while (getline(in, line)) {
	istringstream ss(line.substr(0, line.find('#')));
	string addr, name;
	Sockaddr sa;

	if (!(ss >> addr) || !sa.ip(astringtotchar(addr)))
	    continue;
	while (ss >> name) {
	    ranges::transform(name, name.begin(), ascii_fold<char>);
	    map[name].push_back(sa);
	}
    }
    return map;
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
    Conn *c = pick(req, uticks(), err);

    if (c) {
	const Query out(req.q);

	lkr.unlock();
	if (!(err = c->query(out)))
	    return 0;
	lkr.lock();
	sendError(*c, err);
    }
    pending.erase(id);
    return err;
}

void Resolver::Mux::refresh(const SysConfig &sys) {
    const Config &cfg = dspr.config();
    const tchar *sect = section.c_str();
    const double rt = cfg.get(T("retransmit"), (double)sys.timeout, sect);
    const double tmo = cfg.get(T("timeout"), (double)(sys.timeout *
	sys.attempts), sect);
    const FastLocker lkr(lock);

    balance = cfg.get(T("balance"), true, sect);
    retransmit = max((usec_t)(rt * 1000000.0), (usec_t)100000);
    maxtime = max((usec_t)(tmo * 1000000.0), 2 * retransmit);
    socks = max(tcp ? cfg.get(T("tcpsockets"), 1U, sect) :
	cfg.get(T("udpsockets"), 1U, sect), 1U);
    for (const auto &c : conns)
	c->active = false;
    for (const Sockaddr &sa : sys.servers) {
	const auto it = ranges::find_if(conns, [&](const auto &c) {
	    return c->addr == sa;
	});

	if (it != conns.end())
	    (*it)->active = true;
	else if (tcp)
	    conns.emplace_back(new TCPConn(*this, sa));
	else
	    conns.emplace_back(new UDPConn(*this, sa));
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

	    if (got - off < len + 2) {
		if (in.size() < len + 2)
		    in.resize(len + 2);
		break;
	    }
	    if (len >= 3) {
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
    int sent = 0;

    f[0] = (uchar)(q.size() >> 8);
    f[1] = (uchar)q.size();
    memcpy(f + 2, q.data(), q.size());
    {
	const FastLocker lkr(lock);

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
	    if (!::blocked(sockerrno()))
		conn.mux.failConn(conn, sockerrno());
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

    while ((n = read(buf, sizeof (buf))) > 0)
	if (n < (int)sizeof (buf))
	    conn.mux.onReply(conn, buf, (uint)n);
    if (n < 0)
	conn.mux.failConn(conn, err());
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
	sink.onError(id, rv);
}

void Resolver::Mux::onReply(Conn &c, const uchar *p, uint n) {
    ushort id;
    PendingMap::iterator it;
    usec_t now, usec = 0;
    MuxReq *req;
    int rv;
    Locker lkr(lock);

    if (n < HDRLEN || !(p[2] & 0x80))		// QR
	return;
    id = (ushort)be16(p);
    if ((it = pending.find(id)) == pending.end())
	return;
    req = &it->second;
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
	sink.onError(id, rv);
	return;
    }
    if (req->tried[0] == &c) {
	usec = now - req->last;
	// bucket k holds (125us << k, 250us << k]
	++c.durations[min<usec_t>(usec ? (usec_t)bit_width((usec - 1) / 250) :
	    0, RTT_BUCKETS - 1)];
	c.dursum += usec;
	adjustWeight(c, usec, &req->q);
    }
    pending.erase(it);
    lkr.unlock();
    if (usec)
	dtiming.add(c.qkey, usec);
    sink.onResponse(id, ResolverResponse(p, n), &c);
}

void Resolver::Mux::onTimeout(void) {
    vector<pair<ushort, int>> failed;
    Locker lkr(lock);
    const usec_t now = uticks();

    armed = false;
    while (!retries.empty() && (stale(retries.front()) ||
	retries.front().due <= now)) {
	const Retry r = retries.front();

	retries.pop_front();

	const auto it = pending.find(r.id);

	if (it == pending.end() || it->second.sent != r.sent)
	    continue;

	MuxReq &req = it->second;
	int rv = ETIMEDOUT;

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
	armed = true;
	timeout(onTimeout, (ulong)((retries.front().due - now + 999) / 1000));
    }
    lkr.unlock();
    for (const auto &[id, rv] : failed)
	sink.onError(id, rv);
}

// prefers servers this request hasn't used, weighted by speed
Resolver::Mux::Conn *Resolver::Mux::pick(MuxReq &req, usec_t now, int &err) {
    Conn *lru = nullptr, *pick = nullptr;
    double total = 0.0;
    int lruslot = -1;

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
	double r;

	rng ^= rng >> 12;
	rng ^= rng << 25;
	rng ^= rng >> 27;
	r = (double)(rng * 0x2545F4914F6CDD1DULL >> 11) * 0x1.0p-53 * total;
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
    while (!retries.empty() && stale(retries.front()))
	retries.pop_front();
    retries.push_back({now + retransmit, req.q.id(), req.sent});
    if (!armed) {
	armed = true;
	timeout(onTimeout, (ulong)(retransmit / 1000));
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

void Resolver::Cache::query(DispatchResolv &dr, const Query &q) {
    Locker lkr(lock);
    const msec_t now = mticks();
    Entry *e;
    ushort id;
    Node *node = nullptr;
    int rv;

    if (maxttl) {
	while (!expq.empty() && expq.top().first <= now)
	    expire_top();

	auto [it, fresh] = cache.try_emplace(q);

	if (!fresh) {
	    if (it->second.pending) {
		++concurrent;
		wait(it->second, dr);
	    } else {
		const ResolverResponse resp = aged(it->second, now);
		Mux::Server *server = it->second.server;

		++hits;
		if (denial(resp))
		    ++denialhits;
		lkr.unlock();
		server->hit();
		dr.sendResponse(resp);
	    }
	    return;
	}
	if (other && !other->cache.empty()) {
	    const auto oit = other->cache.find(q);

	    if (oit != other->cache.end() && !oit->second.pending &&
		oit->second.expires > now) {
		const ResolverResponse resp = aged(oit->second, now);
		Mux::Server *server = oit->second.server;

		++hits;
		if (denial(resp))
		    ++denialhits;
		cache.erase(it);
		lkr.unlock();
		server->hit();
		dr.sendResponse(resp);
		return;
	    }
	}
	node = to_address(it);
    }
    ++queries;
    if (idmap.size() + direct.size() >= 0xff00) {
	++rejects;
	if (node)
	    cache.erase(cache.find(node->first));
	lkr.unlock();
	dr.sendResponse(ResolverResponse(ENOBUFS));
	return;
    }
    id = newid();
    e = node ? &node->second : &direct[id];
    e->id = id;
    wait(*e, dr);
    if (node)
	idmap.emplace(id, node);
    ++pending;
    lkr.unlock();
    if ((rv = mux.query(q, id)))
	resolve(id, ResolverResponse(rv), e);
}

void Resolver::Cache::refresh(const SysConfig &sys) {
    const Config &cfg = mux.dispatcher().config();
    const tchar *sect = section.c_str();
    Locker lkr(lock);

    edns = cfg.get(T("edns"), true, sect) ? (ushort)clamp(cfg.get(T(
	"ednssize"), 1232U, sect), 512U, MAXUDP) : (ushort)0;
    maxentries = max(cfg.get(T("cachesize"), 10000U, sect), 1U);
    maxttl = (uint)(cfg.get(T("cachetime"), 5.0, sect) * 60.0);
    minttl = cfg.get(T("mincachetime"), 0U, sect);
    negttl = min(cfg.get(T("negcachetime"), 300U, sect), maxttl);
    lkr.unlock();
    mux.refresh(sys);
}

Resolver::Cache::Stats Resolver::Cache::stats(void) {
    Stats st{cached, concurrent, denialhits, denials, evictions, queries,
	pending, rejects, hits + concurrent + queries, cached - denials,
	hits - denialhits, {}};

    mux.stats(st.servers);
    return st;
}

DispatchResolv *Resolver::Cache::complete(Node &node, const ResolverResponse
    &resp, Mux::Server *server) {
    Entry &e = node.second;
    const uint secs = lifetime(resp);
    DispatchResolv *dr = detach(e);

    e.resp = resp;
    e.pending = false;
    e.server = server;
    if (!secs) {
	cache.erase(cache.find(node.first));
	return dr;
    }
    e.stored = mticks();
    e.expires = e.stored + (msec_t)secs * 1000;
    expq.emplace(e.expires, &node);
    ++cached;
    if (denial(resp))
	++denials;
    while (cached > maxentries) {
	expire_top();
	++evictions;
    }
    return dr;
}

void Resolver::Cache::expire_top(void) {
    const Node *node = expq.top().second;

    if (denial(node->second.resp))
	--denials;
    cache.erase(cache.find(node->first));
    expq.pop();
    --cached;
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
    for (const auto &rr : resp.authority())
	if (rr.type == DNSType::SOA && rr.rdata.size() >= 22)
	    t = min(min(t, ttl(rr.ttl)),
		ttl(be32(rr.rdata.data() + rr.rdata.size() - 4)));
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

void Resolver::Cache::deliver(DispatchResolv *dr,
    const ResolverResponse &resp) {
    while (dr) {
	DispatchResolv *next = dr->nextwaiter;

	dr->nextwaiter = nullptr;
	dr->sendResponse(resp);
	// cancel() may return and dr be freed once this reaches 0
	dr->delivering.fetch_sub(1, memory_order_release);
	dr = next;
    }
}

// cancel() waits until deliver() is done with each waiter
DispatchResolv *Resolver::Cache::detach(Entry &e) {
    DispatchResolv *head = e.waiters;

    for (DispatchResolv *dr = head; dr; dr = dr->nextwaiter) {
	dr->entry = nullptr;
	dr->delivering.fetch_add(1, memory_order_relaxed);
    }
    e.waiters = nullptr;
    return head;
}

// want guards against an id reused after another path answered it
// waiters are woken after unlocking so other lookups don't queue behind them
void Resolver::Cache::resolve(ushort id, const ResolverResponse &resp,
    const Entry *want, Mux::Server *server) {
    Locker lkr(lock);
    DispatchResolv *dr = nullptr;

    if (const auto it = idmap.find(id); it != idmap.end()) {
	Node *node = it->second;

	if (want && want != &node->second)
	    return;
	idmap.erase(it);
	--pending;
	dr = complete(*node, resp, server);
    } else if (const auto dit = direct.find(id); dit != direct.end()) {
	if (want && want != &dit->second)
	    return;
	--pending;
	dr = detach(dit->second);
	direct.erase(dit);
    }
    lkr.unlock();
    deliver(dr, resp);
}

Resolver::Resolver() = default;

Resolver::~Resolver() = default;

Dispatcher &Resolver::dispatcher(void) const {
    return impl->udp.mux.dispatcher();
}

void Resolver::init(Dispatcher &d, const tstring &name) {
    impl = make_unique<Impl>(d, name);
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
	servers([&](const SS &ss, const PrometheusLabel (&l)[3]) {
	    if constexpr (same_as<V, uint>)
		w.counter(f, ss.*m, l);
	    else
		w.gauge(f, (double)(ss.*m), l);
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
    cache({"dns_cache_requests", "Lookups"}, &S::requests);
    cache({"dns_forward_max_concurrent_rejects",
	"Lookups rejected with every query ID in use"}, &S::rejects);
    cache({"dns_forward_pending", "Queries awaiting a reply"}, &S::pending,
	true);
    server({"dns_forward_active", "Server is configured"}, &SS::active);
    server({"dns_forward_cache_hits", "Cache hits on answers from the server"},
	&SS::hits);
    server({"dns_forward_errors", "Server errors"}, &SS::errors);
    servers([&](const SS &ss, const PrometheusLabel (&l)[3]) {
	w.histogram({"dns_forward_request_duration", "Server response time",
	    "seconds"}, RTT_BOUNDS, ss.durations, (double)ss.dursum / 1e6, l);
    });
    server({"dns_forward_requests", "Queries sent to the server"},
	&SS::queries);
    servers([&](const SS &ss, const PrometheusLabel (&l)[3]) {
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
    const Config &cfg = im.udp.mux.dispatcher().config();
    const tchar *sect = im.section.c_str();
    SysConfig sys(SysConfig::load());
    const tstring ns(cfg.get(T("nameservers"), nullptr, sect));
#ifdef _WIN32
    const tstring hosts(cfg.get(T("hosts"), tstring(achartotstring(getenv(
	"SystemRoot") ? getenv("SystemRoot") : "C:\\Windows")) +
	T("\\System32\\drivers\\etc\\hosts"), sect));
#else
    const tstring hosts(cfg.get(T("hosts"), T("/etc/hosts"), sect));
#endif

    if (!ns.empty()) {
	sys.servers.clear();
	Impl::split(ns, T(", \t"), [&](tstring_view tok) {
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
    if (cfg.exists(T("search"), sect)) {
	sys.search.clear();
	Impl::split(cfg.get(T("search"), nullptr, sect), T(", \t"),
	    [&](tstring_view tok) {
	    string s(tstringtoastring(tok));

	    ranges::transform(s, s.begin(), ascii_fold<char>);
	    sys.search.push_back(std::move(s));
	});
    }
    sys.ndots = cfg.get(T("ndots"), sys.ndots, sect);

    Impl::HostMap hm(hosts.empty() ? Impl::HostMap() :
	Impl::load_hosts(hosts));
    Locker lkr(im.lock);

    im.hostmap = std::move(hm);
    im.ndots = sys.ndots;
    im.search = sys.search;
    lkr.unlock();
    im.udp.refresh(sys);
    im.tcp.refresh(sys);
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

    return ace.find("xn--") == string::npos ? ace : idn(ace, false);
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

void DispatchResolv::cancel(void) {
    uint spins = 1;

    {
	const FastLocker lkr(resolver.impl->lock);

	if (entry) {
	    DispatchResolv **p = &entry->waiters;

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

void DispatchResolv::query(DispatchObjCB cb, DispatchObj &co,
    ResolverResponse *out, DNSMode mode, string_view qname, DNSType qtype,
    DNSClass qclass, bool tcpfallback) {
    Resolver::Impl &impl = *resolver.impl;
    Resolver::Query q;

    caller_cb = cb;
    caller = &co;
    o_resp = out;
    fallback = tcpfallback && mode == DNSMode::UDP;
    if (!q.set(qname, qtype, qclass, impl.udp.ednssize())) {
	*out = ResolverResponse(EINVAL);
	co.ready(cb);
	return;
    }
    (mode == DNSMode::TCP ? impl.tcp : impl.udp).query(*this, q);
}

void DispatchResolv::sendResponse(const ResolverResponse &resp) {
    *o_resp = resp;
    if (fallback && resp.tc() && resp.qend())
	ready(tcpquery);
    else
	caller->ready(caller_cb);
}

void DispatchResolv::tcpquery(void) {
    Resolver::Impl &impl = *resolver.impl;
    const uint qe = o_resp->qend();
    Resolver::Query q;

    fallback = false;
    q.set(o_resp->getBuf() + HDRLEN, qe - HDRLEN, impl.udp.ednssize());
    impl.tcp.query(*this, q);
}

void DispatchResolvAddr::cancel(void) {
    for (Leg &leg : legs) {
	leg.dr.cancel();
	leg.cancel();
    }
    DispatchObj::cancel();
}

void DispatchResolvAddr::lookup(DispatchObjCB cb, DispatchObj &co,
    SockaddrList &out, string_view name, ushort p) {
    Resolver::Impl &impl = *resolver.impl;
    bool found = false;
    Sockaddr sa;

    caller_cb = cb;
    caller = &co;
    o_list = &out;
    host.assign(name);
    port = p;
    idx = 0;
    names.clear();
    out.free();
    if (host.empty()) {
	finish(EINVAL);
	return;
    }
    if (host.size() < 64 && sa.ip(astringtotchar(host))) {
	add(sa);
	finish(0);
	return;
    }
    {
	const FastLocker lkr(impl.lock);
	string key(host);

	ranges::transform(key, key.begin(), ascii_fold<char>);
	if (key.size() > 1 && key.back() == '.')
	    key.pop_back();

	const auto it = impl.hostmap.find(key);

	if (it != impl.hostmap.end()) {
	    for (const Sockaddr &a : it->second)
		add(a);
	    found = true;
	} else if (host.back() == '.') {
	    names.push_back(host);
	} else {
	    const bool absolute = (uint)ranges::count(host, '.') >= impl.ndots;

	    if (absolute)
		names.push_back(host);
	    for (const string &s : impl.search)
		names.push_back(host + '.' + s);
	    if (!absolute)
		names.push_back(host);
	}
    }
    if (found)
	finish(0);
    else
	send();
}

void DispatchResolvAddr::add(Sockaddr sa) {
    sa.port(port);
    sa.requestedhost(astringtotstring(host));
    o_list->insert(sa);
}

void DispatchResolvAddr::answered(void) {
    uint n = 0;
    Sockaddr sa;

    if (!legs[0].finished || !legs[1].finished)
	return;
    for (const Leg &leg : legs) {
	const uint len = leg.type == DNSType::A ? 4 : 16;

	for (const auto &rr : leg.resp.answers()) {
	    if (rr.type == leg.type && rr.rdata.size() == len &&
		sa.ip(rr.rdata)) {
		add(sa);
		++n;
	    }
	}
    }
    if (n) {
	finish(0);
	return;
    }
    for (const Leg &leg : legs) {
	const ResolverResponse &r = leg.resp;

	if (r.err() || (r.rcode() != 0 && r.rcode() != 3)) {
	    finish(r.err() ? r.err() : r.rcode() == 2 ? EAGAIN : EIO);
	    return;
	}
    }
    if (++idx < names.size())
	send();
    else
	finish(ENOENT);
}

void DispatchResolvAddr::send(void) {
    // a cached answer can complete the first leg before the second starts
    for (Leg &leg : legs) {
	leg.finished = false;
	leg.resp = ResolverResponse();
    }
    for (Leg &leg : legs)
	leg.dr.query(Leg::done, leg, &leg.resp, DNSMode::UDP, names[idx],
	    leg.type, DNSClass::INTERNET, true);
}
