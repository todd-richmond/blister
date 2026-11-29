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

#ifndef Resolver_h
#define Resolver_h

#include "Dispatch.h"
#include "Socket.h"

enum class DNSType: ushort {
    A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28
};

enum class DNSClass: ushort { INTERNET = 1, CH = 3, HS = 4, ANY = 255 };

enum class DNSMode: ushort { UDP, TCP };

class DispatchResolv;
class PrometheusWriter;

// A DNS response packet, or the error that prevented one
class BLISTER ResolverResponse {
public:
    static constexpr uint HDRLEN = 12;

    struct Record {
	DNSClass dnsclass = DNSClass::INTERNET;
	span<const uchar> rdata;
	uint ttl = 0;
	DNSType type = DNSType::A;
    };

    // input range over the resource records of one response section
    class DLL_LOCAL Records {
    public:
	class iterator {
	public:
	    using difference_type = ptrdiff_t;
	    using iterator_concept = input_iterator_tag;
	    using value_type = Record;

	    iterator() = default;

	    const Record &operator *(void) const { return cur; }
	    const Record *operator ->(void) const { return &cur; }
	    bool operator ==(const iterator &rhs) const {
		return left == rhs.left && offset == rhs.offset;
	    }

	    iterator &operator ++(void) {
		offset = next;
		--left;
		lookahead();
		return *this;
	    }
	    void operator ++(int) { ++*this; }

	private:
	    friend class Records;

	    iterator(const ResolverResponse &r, uint off, uint count):
		left(count), offset(off), resp(&r) {
		lookahead();
	    }

	    void lookahead(void) {
		if (left && (next = resp->record(offset, cur)))
		    return;
		offset = left = next = 0;
	    }

	    Record cur;
	    uint left = 0, next = 0, offset = 0;
	    const ResolverResponse *resp = nullptr;
	};

	Records() = default;
	Records(const ResolverResponse &r, uint o, uint n):
	    count(n), off(o), resp(&r) {}

	iterator begin(void) const {
	    return count ? iterator(*resp, off, count) : iterator();
	}
	bool empty(void) const { return begin() == end(); }
	iterator end(void) const { return {}; }

    private:
	uint count = 0, off = 0;
	const ResolverResponse *resp = nullptr;
    };

    explicit ResolverResponse(int err = 0): error(err) {}
    ResolverResponse(const void *data, uint size);

    uint ancount(void) const;
    Records answers(void) const;
    Records authority(void) const;
    // RFC 1035 escaped text; on success advances data/length past the name
    bool dn_expand(const uchar *&data, uint &length, string &domain) const;
    int err(void) const { return error; }
    const uchar *getBuf(void) const { return buf.get(); }
    uint getLen(void) const { return len; }
    ushort id(void) const;
    bool istempfail(void) const {
	return error || len < HDRLEN || rcode() == 2;
    }
    uint nscount(void) const;
    // offset after the question section, 0 if malformed
    uint qend(void) const;
    int rcode(void) const { return error || len < HDRLEN ? -1 : buf[3] & 0xf; }
    const char *rcode_str(void) const;
    bool tc(void) const { return len >= HDRLEN && (buf[2] & 0x02); }

private:
    friend class Resolver;

    // copy with each TTL reduced by secs for answers served from a cache
    ResolverResponse aged(uint secs) const;
    // fills rec from the record at off; returns the next offset, 0 if bad
    uint record(uint off, Record &rec) const;

    static __forceinline uint rr_end(const uchar *b, uint len, uint off);
    static __forceinline uint skip_name(const uchar *b, uint len, uint off);

    shared_ptr<const uchar[]> buf;
    int error = 0;
    uint len = 0;
};

/*
 * Asynchronous caching resolver. Config section dns.resolver.<name>:
 * nameservers (comma list, default resolv.conf), search, ndots, hosts (file),
 * balance, retransmit, timeout (seconds), edns, ednssize, cachetime (max
 * minutes), mincachetime, negcachetime (seconds), cachesize (entries),
 * udpsockets and tcpsockets per server (default 1). Cache hits age TTLs
 */
class BLISTER Resolver: nocopy {
public:
    Resolver();
    ~Resolver();

    Dispatcher &dispatcher(void) const;
    void init(Dispatcher &d, const tstring &name);
    // CoreDNS-style dns_cache_* and dns_forward_* families
    void metrics(PrometheusWriter &w);
    void refresh(void);

    // UTF-8 A-/U-label input; empty string on failure
    static string domain_to_ace(string_view domain);
    static string normalize_domain(string_view domain);

private:
    class Cache;
    class Impl;
    class Mux;
    class Query;
    class SysConfig;
    friend class DispatchResolv;
    friend class DispatchResolvAddr;

    // UTF-8 <-> ACE conversion; empty on failure or when unsupported
    static string idn(string_view domain, bool ace);

    unique_ptr<Impl> impl;
};

class BLISTER DispatchResolv: public DispatchObj {
public:
    explicit DispatchResolv(Resolver &r): DispatchObj(r.dispatcher()),
	resolver(r) {}
    DispatchResolv(DispatchObj &parent, Resolver &r):
	DispatchObj(child, parent), resolver(r) {}
    ~DispatchResolv() override { DispatchResolv::cancel(); }

    void cancel(void) override;
    // cb runs on co with *out set; tcpfallback retries truncated UDP over TCP
    void query(DispatchObjCB cb, DispatchObj &co, ResolverResponse *out,
	DNSMode mode, string_view qname, DNSType qtype = DNSType::A,
	DNSClass qclass = DNSClass::INTERNET, bool tcpfallback = false);

private:
    friend class Resolver::Cache;

    struct Entry;

    void sendResponse(const ResolverResponse &resp);
    DSP_DECLARE(DispatchResolv, tcpquery);

    DispatchObj *caller = nullptr;
    DispatchObjCB caller_cb = nullptr;
    atomic<uint> delivering = 0;	// wakeups in flight outside the lock
    Entry *entry = nullptr;
    bool fallback = false;
    DispatchResolv *nextwaiter = nullptr;
    ResolverResponse *o_resp = nullptr;
    Resolver &resolver;
};

/*
 * Resolve a host to A then AAAA addresses: IP literals, hosts file, search
 * list and ndots. The result keeps the requested name for TLS identity.
 */
class BLISTER DispatchResolvAddr: public DispatchObj {
public:
    explicit DispatchResolvAddr(Resolver &r): DispatchObj(r.dispatcher()),
	legs{{{*this, r, DNSType::A}, {*this, r, DNSType::AAAA}}},
	resolver(r) {}
    DispatchResolvAddr(DispatchObj &parent, Resolver &r): DispatchObj(child,
	parent), legs{{{*this, r, DNSType::A}, {*this, r, DNSType::AAAA}}},
	resolver(r) {}
    ~DispatchResolvAddr() override { DispatchResolvAddr::cancel(); }

    int err(void) const { return result; }
    void cancel(void) override;
    // cb runs on co once out holds the addresses; err() is set when empty
    void lookup(DispatchObjCB cb, DispatchObj &co, SockaddrList &out,
	string_view host, ushort port = 0);

private:
    // ready() coalesces per object so each lookup needs its own
    class Leg: public DispatchObj {
    public:
	Leg(DispatchResolvAddr &p, Resolver &r, DNSType t):
	    DispatchObj(child, p), dr(p, r), owner(p), type(t) {}

	DSP_DECLARE(Leg, done) {
	    finished = true;
	    owner.answered();
	}

	DispatchResolv dr;
	bool finished = false;
	DispatchResolvAddr &owner;
	ResolverResponse resp;
	DNSType type;
    };

    void add(Sockaddr sa);
    void answered(void);
    void finish(int e) {
	result = e;
	caller->ready(caller_cb);
    }
    void send(void);

    DispatchObj *caller = nullptr;
    DispatchObjCB caller_cb = nullptr;
    string host;
    size_t idx = 0;
    array<Leg, 2> legs;
    vector<string> names;
    SockaddrList *o_list = nullptr;
    ushort port = 0;
    Resolver &resolver;
    int result = 0;
};

#endif // Resolver_h
