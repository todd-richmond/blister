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
#include <fcntl.h>
#include <algorithm>
#include <unordered_map>
#include "Socket.h"

#ifdef _WIN32
#pragma comment(lib, "mswsock.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma warning(disable: 4389)

Sockaddr::SockInit Sockaddr::init;

#else

#include <sys/ioctl.h>
#ifdef __sun__
#include <sys/filio.h>
#endif

#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0	// Windows has no SIGPIPE; others use SO_NOSIGPIPE
#endif

const void *Sockaddr::address(void) const {
    switch (family()) {
    case AF_INET: return &addr.sa4.sin_addr;
    case AF_INET6: return &addr.sa6.sin6_addr;
    case AF_UNIX: return &addr.sau;
    default: return &addr.sa;
    }
}

const tstring &Sockaddr::host(void) const {
    if (family() == AF_UNIX && name.empty()) {
	name = T("unix:");
	name += achartotstring(path());
    }
    if (name.empty()) {
	char buf[NI_MAXHOST];

	if (getnameinfo(&addr.sa, size(), buf, sizeof (buf), NULL, 0,
	    NI_NAMEREQD))
	    name = ip();
	else
	    name = achartotstring(buf);
    }
    return name;
}

Sockaddr::Proto Sockaddr::familyhint(const tchar *&host, Proto proto) {
    if (host && !tstrnicmp(host, T("ipv4:"), 5)) {
	host += 5;
	return dgram(proto) ? UDP4 : TCP4;
    }
    if (host && !tstrnicmp(host, T("ipv6:"), 5)) {
	host += 5;
	return dgram(proto) ? UDP6 : TCP6;
    }
    return proto;
}

addrinfo *Sockaddr::getaddrinfo(const tchar *host, const tchar *service, Proto
    proto) {
    proto = familyhint(host, proto);
    return resolve(host, service, proto, nullptr);
}

addrinfo *Sockaddr::resolve(const tchar *host, const tchar *service, Proto proto,
    const tchar **requested) {
    struct addrinfo *ai, hints{};
    bool any = false;
    const bool ipv6 = host && tstring_view(host).contains(T(':'));

    hints.ai_family = families[proto];
    if (!host || !*host || *host == '*') {
	// prefer dual-stack "::" but fall back to IPv4 on hosts without IPv6
	if (hints.ai_family == AF_UNSPEC) {
	    any = true;
	    hints.ai_family = AF_INET6;
	    hints.ai_flags = AI_ADDRCONFIG;
	}
	hints.ai_flags |= AI_PASSIVE;
	host = nullptr;
    } else if (!tstricmp(host, T("IN6ADDR_ANY"))) {
	hints.ai_family = AF_INET6;
	hints.ai_flags = AI_PASSIVE;
	host = nullptr;
    } else if (!tstricmp(host, T("INADDR_ANY"))) {
	hints.ai_family = AF_INET;
	hints.ai_flags = AI_PASSIVE;
	host = nullptr;
    } else {
	hints.ai_flags = ipv6 || istdigit(*host) ? AI_NUMERICHOST :
	    AI_CANONNAME | AI_ADDRCONFIG;
    }
#ifdef AI_V4MAPPED
    hints.ai_flags |= AI_V4MAPPED;
#endif
    if (service && istdigit(*service))
	hints.ai_flags |= AI_NUMERICSERV;
    hints.ai_socktype = dgram(proto) ? SOCK_DGRAM : SOCK_STREAM;
    if (::getaddrinfo(host ? tchartoachar(host) : NULL, service ?
	tchartoachar(service) : NULL, &hints, &ai)) {
	if (!ipv6 && (hints.ai_flags & AI_NUMERICHOST)) {
	    // digit led names: 3com.com
	    hints.ai_flags = (hints.ai_flags & ~AI_NUMERICHOST) | AI_CANONNAME |
		AI_ADDRCONFIG;
	} else if (any) {
	    hints.ai_family = AF_INET;
	    hints.ai_flags &= ~AI_ADDRCONFIG;
	} else {
	    return nullptr;
	}
	if (::getaddrinfo(host ? tchartoachar(host) : NULL, service ?
	    tchartoachar(service) : NULL, &hints, &ai))
	    return nullptr;
    }
    if (requested && (hints.ai_flags & AI_CANONNAME))
	*requested = host;
    return ai;
}

const tstring &Sockaddr::hostname() {
    static const tstring hname = [] {
	char buf[NI_MAXHOST];

	if (gethostname(buf, sizeof (buf))) {
#ifdef _WIN32
	    tchar tbuf[MAX_COMPUTERNAME_LENGTH + 1];
	    ulong sz = (ulong)std::size(tbuf);

	    return GetComputerName(tbuf, &sz) ? tstring(tbuf) :
		tstring(T("localhost"));
#else
	    return tstring(T("localhost"));
#endif
	}
	const tstring name{achartotstring(buf)};
	const Sockaddr sa(name.c_str());

	return sa.family() == AF_UNSPEC ? name : sa.host();
    }();

    return hname;
}

tstring Sockaddr::ip(void) const {
    ushort fam = family();

    if (fam == AF_INET) {
	char buf[INET_ADDRSTRLEN];

	return achartotstring(inet_ntop(fam, &addr.sa4.sin_addr, buf, sizeof
	    (buf)));
    } else if (fam == AF_INET6) {
	char buf[INET6_ADDRSTRLEN];
	const char *s = inet_ntop(fam, &addr.sa6.sin6_addr, buf, sizeof (buf));

	return achartotstring(v4mapped() ? s + 7 : s);
    }
    return {};
}

bool Sockaddr::ip(const tchar *s) {
    uchar buf[sizeof (in6_addr)];
    const bool v6 = tstring_view(s).contains(T(':'));

    return inet_pton(v6 ? AF_INET6 : AF_INET, tchartoachar(s), buf) == 1 &&
	ip(span(buf, v6 ? sizeof (in6_addr) : sizeof (in_addr)));
}

bool Sockaddr::ip(span<const uchar> a) {
    const ushort p = port();

    if (a.size() != sizeof (in_addr) && a.size() != sizeof (in6_addr))
	return false;
    clear();
    family((sa_family_t)(a.size() == sizeof (in_addr) ? AF_INET : AF_INET6));
#ifdef BSD_BASE
    addr.sa.sa_len = (uint8_t)size(family());
#endif
    memcpy((void *)address(), a.data(), a.size());	// NOSONAR
    port(p);
    return true;
}

ushort Sockaddr::port(void) const {
    switch (family()) {
    case AF_INET: return htons(addr.sa4.sin_port);
    case AF_INET6: return htons(addr.sa6.sin6_port);
    default: return 0;
    }
}

void Sockaddr::port(ushort port) {
    switch (family()) {
    case AF_INET: addr.sa4.sin_port = htons(port); break;
    case AF_INET6: addr.sa6.sin6_port = htons(port); break;
    default: break;
    }
}

Sockaddr::Proto Sockaddr::proto(void) const {
    switch (family()) {
    case AF_INET: return TCP4;
    case AF_INET6: return TCP6;
    case AF_UNIX: return UNIX;
    default: return UNSPEC;
    }
}

bool Sockaddr::service(const tchar *service, Proto proto) {
    Sockaddr sa;

    if (!sa.set(nullptr, service, proto))
	return false;
    port(sa.port());
    return true;
}

bool Sockaddr::set(const addrinfo *ai) {
    return set(ai, {});
}

bool Sockaddr::set(const addrinfo *ai, tstring_view reqhost) {
    requested = tstring(reqhost);
    family((sa_family_t)ai->ai_family);
    memcpy(&addr.sa, ai->ai_addr, ai->ai_addrlen);
    memset((char *)&addr.sa + ai->ai_addrlen, 0, sizeof (addr) -
	ai->ai_addrlen);
    if (ai->ai_canonname)
	name = achartotstring(ai->ai_canonname);
    else if ((family() == AF_INET && addr.sa4.sin_addr.s_addr == INADDR_ANY) ||
	(family() == AF_INET6 && !memcmp(&addr.sa6.sin6_addr,	// NOSONAR
	&in6addr_any, sizeof (in6addr_any))))
	name = T("*");
    else
	name.erase();
    return true;
}

bool Sockaddr::set(const tchar *host, Proto proto) {
    const tchar *p;
    tstring s;

    if (!host || proto == UNIX || tstring_view(host).contains('/') ||
	tstring_view(host).starts_with(T("unix:")))
	return set(host, (const tchar *)nullptr, proto);
    proto = familyhint(host, proto);
    if (*host == '[') {
	p = tstrchr(host + 1, ']');
	if (!p || p == host + 1 || (p[1] && p[1] != ':')) {
	    clear();
	    return false;
	}
	s.assign(host + 1, p);
	host = s.c_str();
	p = p[1] ? p + 1 : nullptr;
    } else if ((p = tstrchr(host, ':')) != nullptr) {
	if (tstring_view(p + 1).contains(T(':'))) {
	    p = nullptr; // IPv6 ports require brackets
	} else {
	    s.assign(host, p);
	    host = s.c_str();
	}
    }
    return set(host, p ? p + 1 : nullptr, proto);
}

bool Sockaddr::set(const tchar *host, ushort portno, Proto proto) {
    tchar portstr[8];

    if (!portno)
	return set(host, (const tchar *)nullptr, proto);
    to_str(portstr, portstr + std::size(portstr), portno);
    return set(host, portstr, proto);
}

bool Sockaddr::set(const tchar *host, const tchar *service, Proto proto) {
    if (host && (host == requested.c_str() || host == name.c_str())) {
	const tstring copy(host);

	return set(copy.c_str(), service, proto);
    }
    clear();
    if (host && !tstrncmp(host, T("unix:"), 5)) {
	host += 5;
	proto = UNIX;
    }
    if (host && (proto == UNIX || tstring_view(host).contains('/'))) {
	const uint sz = sizeof (addr.sau.sun_path);
	const string path = tchartoachar(host);
#ifdef __linux__	// anonymous file support
	const uint anon = !tstring_view(host).contains('/');
#else
	const uint anon = 0;
#endif

	if (path.length() + anon >= sz)
	    return false;
	addr.sau.sun_family = AF_UNIX;
#ifdef BSD_BASE
	addr.sau.sun_len = (uint8_t)sizeof (addr.sau);
#endif
	memcpy(addr.sau.sun_path + anon, path.c_str(), path.length());
	return true;
    }
    const tchar *identity = nullptr;

    proto = familyhint(host, proto);
    addrinfo *ai = resolve(host, service, proto, &identity);

    if (!ai)
	return false;
    set(ai, identity ? tstring_view(identity) : tstring_view());
    freeaddrinfo(ai);
    return true;
}

bool Sockaddr::set(const hostent *h) {
    return set(h, {});
}

bool Sockaddr::set(const hostent *h, tstring_view reqhost) {
    tstring req(reqhost);

    clear();
    family((sa_family_t)h->h_addrtype);
    memcpy((void *)address(), h->h_addr, (size_t)h->h_length);	// NOSONAR
    name = achartotstring(h->h_name);
    requested = std::move(req);
    return true;
}

bool Sockaddr::set(const sockaddr &sa) {
    sockaddr_any tmp;

    ZERO(tmp);
    switch (sa.sa_family) {
    case AF_INET: tmp.sa4 = (const sockaddr_in &)sa; break;
    case AF_INET6: tmp.sa6 = (const sockaddr_in6 &)sa; break;
    case AF_UNIX: tmp.sau = (const sockaddr_un &)sa; break;
    default: tmp.sa = sa; break;
    }
    addr = tmp;
    name.clear();
    requested.clear();
    return true;
}

tstring Sockaddr::service_name(ushort port, Proto proto) {
    char buf[NI_MAXSERV];
    Sockaddr sa(nullptr, port, proto);

    if (getnameinfo(static_cast<const sockaddr *>(sa), sa.size(), NULL, 0,
	buf, sizeof (buf), dgram(proto) ? NI_DGRAM : 0)) {
	tchar pbuf[8];

	to_str(pbuf, pbuf + std::size(pbuf), port);
	return pbuf;
    }
    return achartotstring(buf);
}

ushort Sockaddr::service_port(const tchar *svc, Proto proto) {
    Sockaddr sa;

    return sa.set(nullptr, svc, proto) ? sa.port() : (ushort)0;
}

ushort Sockaddr::size(ushort family) {
    switch (family) {
    case AF_INET: return sizeof (sockaddr_in);
    case AF_INET6: return sizeof (sockaddr_in6);
    case AF_UNIX: return sizeof (sockaddr_un);
    default: return sizeof (sockaddr_any);
    }
}

tstring Sockaddr::str(const tstring &val) const {
    tchar buf[8] = T(":");
    ushort p = port();

    if (!p)
	return val;
    to_str(buf + 1, buf + std::size(buf), p);
    return val.contains(':') ? T("[") + val + T("]") + buf : val + buf;
}

bool SockaddrList::insert(const tchar *host, ushort port, Sockaddr::Proto
    proto) {
    tchar buf[8];

    to_str(buf, buf + std::size(buf), port);
    return insert(host, buf, proto);
}

bool SockaddrList::insert(const tchar *host, const tchar *service,
    Sockaddr::Proto proto) {
    const tchar *identity = nullptr;

    proto = Sockaddr::familyhint(host, proto);
    addrinfo *ai = Sockaddr::resolve(host, service, proto, &identity);

    if (!ai)
	return false;
    for (const addrinfo *elem = ai; elem; elem = elem->ai_next)
	push_back(*new ObjectListNode<Sockaddr>(Sockaddr(elem, identity ?
	    tstring_view(identity) : tstring_view())));
    freeaddrinfo(ai);
    return true;
}

// parse a dotted quad with up to 3 digits per octet
bool CIDR::parse_ip(const tchar *&p, uint32_t &ip) {
    uint32_t v = 0;

    for (int i = 0; i < 4; i++) {
	int n = 0;
	uint32_t o = 0;

	if (i) {
	    if (*p != '.')
		return false;
	    p++;
	}
	for (; n < 3 && istdigit(*p); n++)
	    o = o * 10 + (uint32_t)(*p++ - '0');
	if (!n || o > 255)
	    return false;
	v = v << 8 | o;
    }
    ip = v;
    return true;
}

bool CIDR::add(const tchar *addrs) {
    static constexpr tchar delims[] = T(",; \t\r\n");
    size_t sz = ranges.size();

    while (addrs && *addrs) {
	const tchar *p = addrs;
	uint32_t lo = 0, hi;
	bool ok = parse_ip(p, lo);

	hi = lo;
	if (ok && *p == '/') {
	    uint maskbits = 0;
	    int n = 0;

	    for (p++; n < 2 && istdigit(*p); n++)
		maskbits = maskbits * 10 + (uint)(*p++ - '0');
	    ok = n && maskbits >= 1 && maskbits <= 32;
	    if (ok) {
		uint32_t host = maskbits == 32 ? 0 : 0xFFFFFFFFU >> maskbits;

		hi = lo | host;
		lo &= ~host;
	    }
	} else if (ok && *p == '-') {
	    p++;
	    ok = parse_ip(p, hi) && hi >= lo;
	}
	if (ok && *p && !tstring_view(delims).contains(*p))
	    ok = false;
	if (ok)
	    ranges.push_back({lo, hi});
	addrs += tstrcspn(addrs, delims);
	addrs += tstrspn(addrs, delims);
    }
    if (ranges.size() == sz)
	return false;
    ranges::sort(ranges);

    size_t n = 0;

    for (size_t i = 1; i < ranges.size(); i++) {
	if ((uint64_t)ranges[i].rmin <= (uint64_t)ranges[n].rmax + 1)
	    ranges[n].rmax = max(ranges[n].rmax, ranges[i].rmax);
	else
	    ranges[++n] = ranges[i];
    }
    ranges.resize(n + 1);
    return true;
}

bool CIDR::find(const tchar *addr) const {
    uint32_t ip;

    return parse_ip(addr, ip) && find(ip);
}

bool CIDR::find(uint addr) const {
    auto it = ranges::upper_bound(ranges, addr, ranges::less{}, &Range::rmin);

    return it != ranges.begin() && addr <= (--it)->rmax;
}

Socket &Socket::operator =(socket_t sock) {
    int type = sbuf->type;

    if (sbuf->release())
	sbuf->reset(type, sock);
    else
	sbuf = new SocketBuf(type, sock, false);
    return *this;
}

Socket &Socket::operator =(const Socket &r) {
    if (this == &r || sbuf == r.sbuf)
	return *this;
    if (sbuf->release())
	delete sbuf;
    sbuf = r.sbuf;
    sbuf->reference();
    return *this;
}

Socket &Socket::operator =(Socket &&r) noexcept {
    if (this == &r)
	return *this;

    SocketBuf *old = sbuf;

    sbuf = r.sbuf;
    if (old->release()) {
	old->reset(sbuf->type, SOCK_INVALID);
	old->own = true;
	r.sbuf = old;
    } else {
	r.sbuf = new SocketBuf(sbuf->type, SOCK_INVALID, true);
    }
    return *this;
}

bool Socket::accept(Socket &sock, bool _cloexec, bool nonblock) {
    sock.close();
    do {
#ifdef __linux__
	socket_t fd = ::accept4(sbuf->sock, NULL, NULL, (_cloexec ?
	    SOCK_CLOEXEC : 0) | (nonblock ? SOCK_NONBLOCK : 0));
#else
	socket_t fd = ::accept(sbuf->sock, NULL, NULL);
#endif

	sock.sbuf->sock = fd;
	if (LIKELY(check(fd == SOCK_INVALID ? -1 : 0))) {
	    sock.sbuf->type = sbuf->type;
	    sock.sbuf->own = true;
	    sock.sbuf->blck = !nonblock;
#ifdef SO_NOSIGPIPE
	    (void)sock.setsockopt(SOL_SOCKET, SO_NOSIGPIPE, true);
#endif
#ifndef __linux__
	    if (_cloexec)
		sock.cloexec();
	    if (nonblock)
		sock.blocking(false);
#endif
	    return true;
	}
    } while (interrupted());
    return false;
}

bool Socket::bind(const Sockaddr &sa, bool reuse) {
    if (!*this && !open(sa.family()))
	return false;
    if (reuse && sa.proto() != Sockaddr::UNIX && !reuseaddr(true))
	return false;
    // accept IPv4 on "::" where IPV6_V6ONLY defaults on (Windows, BSD)
    if (sa.family() == AF_INET6 &&
	IN6_IS_ADDR_UNSPECIFIED((const in6_addr *)sa))
	(void)setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, false);
    if (!check(::bind(sbuf->sock, static_cast<const sockaddr *>(sa),
	sa.size())))
	return false;
    if (sa.proto() == Sockaddr::UNIX && ((const sockaddr_un *)sa)->sun_path[0])
	sbuf->unlink(sa.path());
    return true;
}

bool Socket::connect(const Sockaddr &sa, uint msec) {
    bool ret = false;

    if (!*this && !open(sa.family()))
	return false;

    const bool timed = msec != SOCK_INFINITE && sbuf->blck;

    if (timed && !blocking(false))
	return false;
    if (check(::connect(sbuf->sock, static_cast<const sockaddr *>(sa),
	sa.size()))) {
	ret = true;
    } else if (msec && msec != SOCK_INFINITE &&
#ifdef _WIN32
	blocked()) {
	fd_set wset, eset;
	timeval tv{(long)(msec / 1000), (long)((msec % 1000) * 1000)};

	// Winsock reports failed connects in the exception set.
	wset.fd_count = eset.fd_count = 1;
	wset.fd_array[0] = eset.fd_array[0] = sbuf->sock;
	const int ready = select(0, nullptr, &wset, &eset, &tv);
#else
	(sbuf->err == EINPROGRESS || sbuf->err == EALREADY || interrupted())) {
	const int ready = pollone(sbuf->sock, POLLOUT, msec);
#endif

	if (ready <= 0)
	    sbuf->err = ready ? sockerrno() : WSAETIMEDOUT;
	else if (int err; getsockopt(SOL_SOCKET, SO_ERROR, err))
	    ret = !(sbuf->err = err);
    }
    if (timed) {
	const int err = sbuf->err;

	if (!blocking(true))
	    return false;
	sbuf->err = err;
    }
    return ret;
}

tstring Socket::errstr(void) const {
    if (sbuf->err == EOF)
	return T("socket EOF");
    if (sbuf->layer && sbuf->err == EPROTO) {
	tstring s(sbuf->layer->errstr());

	if (!s.empty())
	    return s;
    }

#ifdef _WIN32
    tchar buf[32];

    tsprintf(buf, T("socket err %d"), (int)sbuf->err);
    return buf;
#else
    return tstrerror(sbuf->err);
#endif
}

bool Socket::listen(int queue) {
    return check(::listen(sbuf->sock, queue));
}

bool Socket::movehigh(void) {
#ifndef _WIN32
    if (sbuf->sock > 2 && sbuf->sock < 1024) {
	int fd;

#ifdef F_DUPFD_CLOEXEC
	fd = fcntl(sbuf->sock, F_DUPFD_CLOEXEC, 1024);
#else
	fd = fcntl(sbuf->sock, F_DUPFD, 1024);
#endif
#ifdef __sun__				// Solaris stdio has lower 256 limit
	if (fd == -1)
	    fd = fcntl(sbuf->sock, F_DUPFD_CLOEXEC, 256);
#endif
	if (fd == -1) {
	    (void)fcntl(sbuf->sock, F_SETFD, FD_CLOEXEC);
	} else {
#ifndef F_DUPFD_CLOEXEC
	    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
	    ::closesocket(sbuf->sock);
	    sbuf->sock = fd;
	}
    }
#endif
    return true;
}

bool Socket::open(int family) {
    close();
#ifdef SOCK_CLOEXEC
    sbuf->sock = ::socket(family, sbuf->type | SOCK_CLOEXEC, 0);
#else
    sbuf->sock = ::socket(family, sbuf->type, 0);
#endif
    sbuf->own = true;
    sbuf->blck = true;
    if (!check(sbuf->sock == SOCK_INVALID ? -1 : 0))
	return false;
#ifndef SOCK_CLOEXEC
    (void)cloexec();
#endif
#ifdef SO_NOSIGPIPE
    (void)setsockopt(SOL_SOCKET, SO_NOSIGPIPE, true);
#endif
    return true;
}

bool Socket::shutdown(bool in, bool out) {
    return check(::shutdown(sbuf->sock, in && out ? 2 : (in ? 0 : 1)));
}

bool Socket::blocking(bool on) {
#ifdef _WIN32
    ulong mode = on ? 0 : 1;
#else
    int mode = on ? 0 : 1;
#endif

    if (!check(ioctlsocket(sbuf->sock, FIONBIO, &mode)))
	return false;
    sbuf->blck = on;
    return true;
}

bool Socket::cloexec(void) {
#ifdef _WIN32
    return true;
#else
    return fcntl(sbuf->sock, F_SETFD, FD_CLOEXEC) != -1;
#endif
}

#ifdef TCP_CORK
#define CORK_VAL TCP_CORK
#elif defined(TCP_NOPUSH)
#define CORK_VAL TCP_NOPUSH
#endif

bool Socket::cork(void) const {
#ifdef CORK_VAL
    return getsockopt(IPPROTO_TCP, CORK_VAL) > 0;
#else
    return true;
#endif
}

bool Socket::cork(bool on) {
#ifdef CORK_VAL
    return setsockopt(IPPROTO_TCP, CORK_VAL, on);
#else
    (void)on;
    return true;
#endif
}

bool Socket::linger(ushort sec) {
    struct linger lg;

    lg.l_onoff = sec != (ushort)-1;
    lg.l_linger = lg.l_onoff ? sec : 0;
    return setsockopt(SOL_SOCKET, SO_LINGER, lg);
}

bool Socket::loopback(void) const {
#ifdef SO_USELOOPBACK
    return getsockopt(SOL_SOCKET, SO_USELOOPBACK) > 0;
#else
    return true;
#endif
}

bool Socket::loopback(bool on) {
#ifdef SO_USELOOPBACK
    return setsockopt(SOL_SOCKET, SO_USELOOPBACK, on);
#else
    (void)on;
    return true;
#endif
}

bool Socket::peername(Sockaddr &sa) {
    socklen_t sz = Sockaddr::size(AF_UNSPEC);

    return check(getpeername(sbuf->sock, sa.data(), &sz));
}

#ifdef __linux__
#include <linux/netfilter_ipv4.h>

// IP6T_SO_ORIGINAL_DST == SO_ORIGINAL_DST; mapped IPv4 is IPv4 conntrack
bool Socket::proxysockname(Sockaddr &sa) {
    Sockaddr local;
    socklen_t sz = Sockaddr::size(AF_UNSPEC);

    return sockname(local) && check(::getsockopt(sbuf->sock, local.ipv6() &&
	!local.v4mapped() ? SOL_IPV6 : SOL_IP, SO_ORIGINAL_DST, sa.data(),
	&sz));
}
#endif

// wait for the socket to become readable/writable within rto/wto
bool Socket::iowait(bool out) const {
    const uint msec = out ? sbuf->wto : sbuf->rto;

    // poll ignores a closed socket and would wait for the whole timeout
    if (sbuf->sock == SOCK_INVALID) {
	sbuf->err = WSAENOTSOCK;
	return false;
    }
#ifdef _WIN32
    SocketSet sset(1), ioset(1), eset(1);

    sset.set(sbuf->sock);
    if ((out ? sset.opoll(ioset, eset, msec) : sset.ipoll(ioset, eset, msec)) &&
	!ioset.empty())
	return true;
#else
    const int ready = pollone(sbuf->sock, (short)(out ? POLLOUT : POLLIN), msec);

    if (ready > 0)
	return true;
    if (ready < 0) {
	sbuf->err = errno;
	return false;
    }
#endif
    sbuf->err = WSAEWOULDBLOCK;
    return false;
}

#ifndef _WIN32
int Socket::pollone(socket_t fd, short events, uint msec) {
    pollfd p{fd, events, 0};
    const msec_t end = msec && msec != SOCK_INFINITE ? mticks() + msec : 0;

    for (;;) {
	const int left = msec == SOCK_INFINITE ? -1 : (int)min(msec, (uint)INT_MAX);
	const int ready = poll(&p, 1, left);

	if (ready > 0) {
	    if (!(p.revents & POLLNVAL))
		return ready;
	    errno = EBADF;
	    return -1;
	}
	if (ready < 0 && !::interrupted(errno))
	    return -1;
	if (!left || (ready == 0 && msec <= (uint)INT_MAX))
	    return 0;
	if (!end)
	    continue;

	const msec_t now = mticks();

	if (now >= end)
	    return 0;
	msec = (uint)(end - now);
    }
}
#endif

bool Socket::ktimeo(bool out) const {
    const uint msec = out ? sbuf->wto : sbuf->rto;
#ifdef _WIN32
    // milliseconds
    DWORD tv = msec == SOCK_INFINITE ? 0 : max(msec, 1U);
#else
    timeval tv{};

    if (msec != SOCK_INFINITE) {
	tv.tv_sec = (time_t)(msec / 1000);
	// zero would mean no timeout
	tv.tv_usec = (suseconds_t)(msec ? msec % 1000 * 1000 : 1000);
    }
#endif
    if (!::setsockopt(sbuf->sock, SOL_SOCKET, out ? SO_SNDTIMEO : SO_RCVTIMEO,
	(const char *)&tv, sizeof (tv))) {
	(out ? sbuf->kwto : sbuf->krto) = msec;
	return true;
    }
    return msec == SOCK_INFINITE || !blocking() || iowait(out);
}

ssize_t Socket::rdret(ssize_t in) const {
    if (LIKELY(in > 0))
	return in;
    if (in)
	return blocked() && !timedout(false) ? 0 : in;
    if (!stream())
	return 0;
    sbuf->err = EOF;
    return -1;
}

long Socket::handshake(void) const {
    long ret;

    if (!iotimeo(false) || !iotimeo(true))
	return -1;
    do {
	if ((ret = sbuf->layer->handshake(*this)) > 0)
	    return 1;
    } while (ret < 0 && interrupted());
    if (!ret) {
	sbuf->err = EOF;
	return -1;
    }
    return (long)wrret(ret);
}

ssize_t Socket::layerread(iovec *iov, int count) const {
    ssize_t in = 0;

    if (!iotimeo(false))
	return -1;
    for (int i = 0; i < count; ++i) {
	ssize_t n;

	if (!iov[i].iov_len)
	    continue;
	do {
	    n = sbuf->layer->read(*this, iov[i].iov_base, iov[i].iov_len);
	} while (n < 0 && interrupted());
	if (n <= 0)
	    return in ? in : rdret(n);
	in += n;
	if ((size_t)n < iov[i].iov_len)
	    break;
    }
    return in;
}

ssize_t Socket::layerwrite(const iovec *iov, int count) const {
    ssize_t out;

    if (!iotimeo(true))
	return -1;
    do {
	out = sbuf->layer->write(*this, iov, count);
    } while (out < 0 && interrupted());
    return wrret(out);
}

int Socket::read(void *buf, uint sz) const {
    int in;

    if (UNLIKELY(sbuf->layer)) {
	iovec iov;

	iov.iov_base = (char *)buf;
	iov.iov_len = (iovlen_t)sz;
	return (int)layerread(&iov, 1);
    }
    do {
	if (!iotimeo(false))
	    return -1;
	if (check(in = (int)recv(sbuf->sock, (char *)buf, (SOCK_SIZE_T)sz, 0)))
	    break;
    } while (interrupted());
    return (int)rdret(in);
}

int Socket::read(void *buf, uint sz, Sockaddr &sa) const {
    int in;

    do {
	socklen_t asz = Sockaddr::size(AF_UNSPEC);

	if (!iotimeo(false))
	    return -1;
	if (check(in = (int)recvfrom(sbuf->sock, (char *)buf, (SOCK_SIZE_T)sz,
	    0, sa.data(), &asz)))
	    break;
    } while (interrupted());
    return (int)rdret(in);
}

ssize_t Socket::readv(iovec *iov, int count) const {
    ssize_t in;

    if (UNLIKELY(sbuf->layer))
	return layerread(iov, count);
    do {
	if (!iotimeo(false))
	    return -1;
#ifdef _WIN32
	DWORD flags = 0, n;

	in = -1;
	if (check(WSARecv(sbuf->sock, iov, (DWORD)count, &n, &flags, NULL,
	    NULL))) {
	    in = n;
	    break;
	}
#else
	if (check(in = ::readv(sbuf->sock, iov, count)))
	    break;
#endif
    } while (interrupted());
    return rdret(in);
}

ssize_t Socket::readv(iovec *iov, int count, Sockaddr &sa) const {
    ssize_t in;

    do {
	if (!iotimeo(false))
	    return -1;
#ifdef _WIN32
	DWORD flags = 0, n;
	int asz = Sockaddr::size(AF_UNSPEC);

	in = -1;
	if (check(WSARecvFrom(sbuf->sock, iov, (DWORD)count, &n, &flags,
	    sa.data(), &asz, NULL, NULL))) {
	    in = n;
	    break;
	}
#else
	msghdr msgh {};

	msgh.msg_name = sa.data();
	msgh.msg_namelen = Sockaddr::size(AF_UNSPEC);
	msgh.msg_iov = iov;
	msgh.msg_iovlen = static_cast<decltype(msgh.msg_iovlen)>(count);
	if (check(in = ::recvmsg(sbuf->sock, &msgh, 0)))
	    break;
#endif
    } while (interrupted());
    return rdret(in);
}

#ifndef _WIN32
ssize_t Socket::sendmsg(const msghdr &msgh, int flags) const {
    ssize_t out;

    if (UNLIKELY(sbuf->layer)) {
	if (msgh.msg_name || msgh.msg_namelen || msgh.msg_control ||
	    msgh.msg_controllen || flags) {
	    sbuf->err = EOPNOTSUPP;
	    return -1;
	}
	return layerwrite(msgh.msg_iov, (int)msgh.msg_iovlen);
    }
    do {
	if (!iotimeo(true))
	    return -1;
	if (check(out = ::sendmsg(sbuf->sock, &msgh, flags | MSG_NOSIGNAL)))
	    break;
    } while (interrupted());
    return wrret(out);
}
#endif

bool Socket::sockname(Sockaddr &sa) {
    socklen_t sz = Sockaddr::size(AF_UNSPEC);

    return check(getsockname(sbuf->sock, sa.data(), &sz));
}

int Socket::write(const void *buf, uint sz) const {
    int out;

    if (UNLIKELY(sbuf->layer)) {
	iovec iov;

	iov.iov_base = (char *)buf;		// NOSONAR
	iov.iov_len = (iovlen_t)sz;
	return (int)layerwrite(&iov, 1);
    }
    do {
	if (!iotimeo(true))
	    return -1;
	if (check(out = (int)send(sbuf->sock, (const char *)buf,
	    (SOCK_SIZE_T)sz, MSG_NOSIGNAL)))
	    break;
    } while (interrupted());
    return (int)wrret(out);
}

int Socket::write(const void *buf, uint sz, const Sockaddr &sa) const {
    int out;

    do {
	if (!iotimeo(true))
	    return -1;
	if (check(out = (int)sendto(sbuf->sock, (const char *)buf,
	    (SOCK_SIZE_T)sz, MSG_NOSIGNAL, static_cast<const sockaddr *>(sa),
	    sa.size())))
	    break;
    } while (interrupted());
    return (int)wrret(out);
}

ssize_t Socket::writev(const iovec *iov, int count) const {
#ifdef _WIN32
    DWORD n;

    if (UNLIKELY(sbuf->layer))
	return layerwrite(iov, count);
    if (!iotimeo(true))
	return -1;
    return wrret(check(WSASend(sbuf->sock, (iovec *)iov, // NOSONAR
	(DWORD)count, &n, 0, NULL, NULL)) ? (ssize_t)n : -1);
#else
    msghdr msgh {};

    msgh.msg_iov = (iovec *)iov;			// NOSONAR
    msgh.msg_iovlen = static_cast<decltype(msgh.msg_iovlen)>(count);
    return sendmsg(msgh, 0);	// writev() can't pass MSG_NOSIGNAL
#endif
}

ssize_t Socket::writev(const iovec *iov, int count, const Sockaddr &sa)
    const {
#ifdef _WIN32
    DWORD n;

    if (!iotimeo(true))
	return -1;
    return wrret(check(WSASendTo(sbuf->sock, (iovec *)iov, // NOSONAR
	(DWORD)count, &n, 0, static_cast<const sockaddr *>(sa), sa.size(),
	NULL, NULL)) ? (ssize_t)n : -1);
#else
    msghdr msgh {};

    msgh.msg_name = (void *)(const sockaddr *)sa;	// NOSONAR
    msgh.msg_namelen = sa.size();
    msgh.msg_iov = (iovec *)iov;			// NOSONAR
    msgh.msg_iovlen = static_cast<decltype(msgh.msg_iovlen)>(count);
    return sendmsg(msgh, 0);
#endif
}

bool SocketSet::ipoll(SocketSet &iset, SocketSet &eset, uint msec) const {
#ifdef _WIN32
    struct timeval tv = { (long)(msec / 1000), long((msec % 1000) * 1000) };

    eset = iset = *this;
    if (select(0, iset.fdset(), NULL, eset.fdset(),
	msec == SOCK_INFINITE ? NULL : &tv) == -1)
	return false;
    iset.sz = iset.fds->fd_count;
    eset.sz = eset.fds->fd_count;
    return true;
#else
    int ret;
    uint u;

    for (u = 0; u < sz; u++)
	fds[u].events = POLLIN;
    iset.clear();
    eset.clear();
    while ((ret = poll(fds.get(), sz, (int)msec)) < 0 && ::interrupted(errno))
	;
    if (ret <= 0)
	return ret == 0;
    for (u = 0; u < sz; u++) {
	if (fds[u].revents & POLLIN)
	    iset.set(fds[u].fd);
	if (fds[u].revents & (POLLERR | POLLHUP))
	    eset.set(fds[u].fd);
    }
    return true;
#endif
}

bool SocketSet::opoll(SocketSet &oset, SocketSet &eset, uint msec) const {
#ifdef _WIN32
    struct timeval tv = { (long)(msec / 1000), (long)((msec % 1000) * 1000) };

    eset = oset = *this;
    if (select(0, NULL, oset.fdset(), eset.fdset(),
	msec == SOCK_INFINITE ? NULL : &tv) == -1)
	return false;
    oset.sz = oset.fds->fd_count;
    eset.sz = eset.fds->fd_count;
    return true;
#else
    int ret;
    uint u;

    for (u = 0; u < sz; u++)
	fds[u].events = POLLOUT;
    oset.clear();
    eset.clear();
    while ((ret = poll(fds.get(), sz, (int)msec)) < 0 && ::interrupted(errno))
	;
    if (ret <= 0)
	return ret == 0;
    for (u = 0; u < sz; u++) {
	if (fds[u].revents & POLLOUT)
	    oset.set(fds[u].fd);
	else if (fds[u].revents & (POLLERR | POLLHUP))
	    eset.set(fds[u].fd);
    }
    return true;
#endif
}

bool SocketSet::iopoll(SocketSet &iset, SocketSet &oset, SocketSet &eset,
    uint msec) const {
#ifdef _WIN32
    struct timeval tv = { (long)(msec / 1000), (long)((msec % 1000) * 1000) };

    eset = iset = oset = *this;
    if (select(0, iset.fdset(), oset.fdset(), eset.fdset(),
	msec == SOCK_INFINITE ? NULL : &tv) == -1)
	return false;
    iset.sz = iset.fds->fd_count;
    oset.sz = oset.fds->fd_count;
    eset.sz = eset.fds->fd_count;
    return true;
#else
    int ret;
    uint u;

    for (u = 0; u < sz; u++)
	fds[u].events = POLLIN | POLLOUT;
    iset.clear();
    oset.clear();
    eset.clear();
    while ((ret = poll(fds.get(), sz, (int)msec)) < 0 && ::interrupted(errno))
	;
    if (ret <= 0)
	return ret == 0;
    for (u = 0; u < sz; u++) {
	if (fds[u].revents & POLLIN)
	    iset.set(fds[u].fd);
	if (fds[u].revents & POLLOUT)
	    oset.set(fds[u].fd);
	if (fds[u].revents & (POLLERR | POLLHUP))
	    eset.set(fds[u].fd);
    }
    return true;
#endif
}

bool SocketSet::iopoll(const SocketSet &rset, SocketSet &iset,
    const SocketSet &wset, SocketSet &oset, SocketSet &eset, uint msec) {
    uint u;
#ifdef _WIN32
    struct timeval tv = { (long)(msec / 1000), (long)((msec % 1000) * 1000) };

    eset = iset = rset;
    oset = wset;
    for (u = 0; u < oset.sz; u++)
	if (!eset.get(oset[u]))
	    eset.set(oset[u]);
    if (select(0, iset.fdset(), oset.fdset(), eset.fdset(),
	msec == SOCK_INFINITE ? NULL : &tv) == -1)
	return false;
    iset.sz = iset.fds->fd_count;
    oset.sz = oset.fds->fd_count;
    eset.sz = eset.fds->fd_count;
    return true;
#else
    int ret;
    SocketSet sset;
    bool ro = true;
    const bool hashed = (size_t)rset.sz * wset.sz > 256;
    unordered_map<socket_t, uint> idx;

    if (hashed) {
	idx.reserve(rset.sz);
	for (u = 0; u < rset.sz; u++)
	    idx.emplace(rset[u], u);
    }
    for (u = 0; u < rset.sz; u++)
	rset.fds[u].events = POLLIN;
    for (u = 0; u < wset.sz; u++) {
	uint uu = rset.sz;

	if (hashed) {
	    auto it = idx.find(wset[u]);

	    if (it != idx.end())
		uu = it->second;
	} else {
	    for (uu = 0; uu < rset.sz && rset[uu] != wset[u]; uu++)
		;
	}
	if (uu < rset.sz) {
	    (ro ? rset : sset).fds[uu].events |= POLLOUT;
	} else {
	    if (ro) {
		ro = false;
		sset = rset;
	    }
	    sset.set(wset[u]);
	    sset.fds[sset.size() - 1].events = POLLOUT;
	}
    }
    iset.clear();
    oset.clear();
    eset.clear();
    const SocketSet &ps = ro ? rset : sset;

    while ((ret = poll(ps.fds.get(), ps.sz, (int)msec)) < 0 &&
	::interrupted(errno))
	;
    if (ret <= 0)
	return ret == 0;
    for (u = 0; u < ps.sz; u++) {
	const pollfd &pfd = ps.fds[u];

	if (pfd.revents & POLLIN)
	    iset.set(pfd.fd);
	if (pfd.revents & POLLOUT)
	    oset.set(pfd.fd);
	if (pfd.revents & (POLLERR | POLLHUP))
	    eset.set(pfd.fd);
    }
    return true;
#endif
}

