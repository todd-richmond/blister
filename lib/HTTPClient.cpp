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
#include <array>
#include <ctype.h>
#include <time.h>
#include "HTTPClient.h"
#include "Log.h"
#include "SMTPClient.h"

static constexpr ulong MaxBody = 256UL * 1024 * 1024;
static constexpr size_t MaxCopy = size_t{4} * 1024;	// request + small body
static constexpr size_t MaxHdrs = size_t{64} * 1024;	// status + header bytes
static constexpr size_t MaxPipeline = 16;
static constexpr ulong MaxKeep = 64UL * 1024;		// reused response buf

static constexpr auto hex_lut = [] {
    array<uchar, 256> t{};

    t.fill(255);
    for (size_t i = 0; i < 10; i++)
	t['0' + i] = (uchar)i;
    for (size_t i = 0; i < 6; i++)
	t['a' + i] = t['A' + i] = (uchar)(10 + i);
    return t;
}();

static constexpr uchar hexval(tuchar c) {
    if constexpr (sizeof (tuchar) > 1) {
	if (c >= hex_lut.size())
	    return 255;
    }
    return hex_lut[c];
}

static constexpr int hexbyte(tuchar hi, tuchar lo) {
    const uchar h = hexval(hi), l = hexval(lo);

    return (h | l) > 15 ? -1 : (h << 4) | l;
}

tstring URL::fullpath(void) const {
    tstring s(protstr);

    s.reserve(protstr.length() + hoststr.length() + rpath.length() +
	rquery.length() + 16);
    s += T("://");
    if (!portnum) {
	for (tchar c : hoststr) {		// unix socket path
	    if (c == '/')
		s += T("%2F");
	    else
		s += c;
	}
    } else {
	const bool v6 = hoststr.contains(':');

	if (v6)
	    s += '[';
	s += hoststr;
	if (v6)
	    s += ']';
	if (portnum != (protstr == T("https") ? 443 : 80)) {
	    tchar buf[8];

	    buf[0] = ':';
	    to_str(buf + 1, buf + 8, portnum);
	    s += buf;
	}
    }
    s += rpath;
    if (!rquery.empty()) {
	s += '?';
	s += rquery;
    }
    return s;
}

bool URL::set(const tchar *url) {
    if (!url) {
	protstr = T("http");
	hoststr = T("localhost");
	portnum = 80;
	rpath = T("/");
	rquery.erase();
	userstr.erase();
	passstr.erase();
	return true;
    }

    tstring_view u(url), auth, rest;
    tstring p(T("http")), h, us, pw;
    size_t pos = u.find(T("://"));
    ushort pt;

    if (pos != tstring_view::npos && pos < u.find_first_of(T("/?#"))) {
	if (!pos)
	    return false;
	p.assign(u.substr(0, pos));
	for (tchar &c : p)
	    c = (tchar)totlower(c);
	u.remove_prefix(pos + 3);
    }
    pos = u.find_first_of(T("/?#"));
    auth = u.substr(0, pos);
    rest = pos == tstring_view::npos ? tstring_view() : u.substr(pos);
    pos = auth.rfind('@');
    if (pos != tstring_view::npos) {
	const tstring_view info = auth.substr(0, pos);
	const size_t colon = info.find(':');

	us.assign(info.substr(0, colon));
	if (colon != tstring_view::npos)
	    pw.assign(info.substr(colon + 1));
	unescape(us, false);
	unescape(pw, false);
	auth.remove_prefix(pos + 1);
    }
    if (p == T("http+unix") || p == T("https+unix")) {
	h.assign(auth);
	unescape(h, false);
	pt = 0;
    } else {
	tstring_view portstr;

	pt = p == T("https") ? 443 : 80;
	if (!auth.empty() && auth.front() == '[') {
	    pos = auth.find(']');
	    if (pos == tstring_view::npos)
		return false;
	    h.assign(auth.substr(1, pos - 1));
	    portstr = auth.substr(pos + 1);
	} else {
	    pos = auth.find(':');
	    h.assign(auth.substr(0, pos));
	    portstr = pos == tstring_view::npos ? tstring_view() :
		auth.substr(pos);
	}
	if (!portstr.empty()) {
	    uint n = 0;

	    if (portstr.front() != ':')
		return false;
	    portstr.remove_prefix(1);
	    if (portstr.empty() || portstr.size() > 5)
		return false;
	    for (tchar c : portstr) {
		if (!istdigit(c))
		    return false;
		n = n * 10 + (uint)(c - '0');
	    }
	    if (!n || n > 65535)
		return false;
	    pt = (ushort)n;
	}
	if (h.empty())
	    h = T("localhost");
    }
    rest = rest.substr(0, rest.find('#'));
    pos = rest.find('?');
    protstr = std::move(p);
    hoststr = std::move(h);
    portnum = pt;
    userstr = std::move(us);
    passstr = std::move(pw);
    rpath.assign(rest.substr(0, pos));
    if (rpath.empty())
	rpath = T("/");
    rquery.assign(pos == tstring_view::npos ? tstring_view() :
	rest.substr(pos + 1));
    return true;
}

tstring URL::escape(tstring_view str, tstring_view safe) {
    static constexpr char hex[] = "0123456789ABCDEF";
#ifdef UNICODE
    const string bytes = wchartoastring(str);
#else
    const string_view bytes = str;
#endif
    tstring s;

    s.reserve(bytes.size());
    for (const char c : bytes) {
	const auto u = (uchar)c;

	if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') ||
	    (u >= '0' && u <= '9') || u == '-' || u == '.' || u == '_' ||
	    u == '~' || (u < 0x80 && safe.contains((tchar)u))) {
	    s += (tchar)u;
	} else {
	    s += '%';
	    s += (tchar)hex[u >> 4];
	    s += (tchar)hex[u & 15];
	}
    }
    return s;
}

// skip to each escape with vectorized strcspn
template<class C> size_t URL::decode(C *str, bool plus) {
    const C set[] = {C('%'), C(plus ? '+' : '\0'), C('\0')};
    const auto span = [&set](const C *s) {
	if constexpr (sizeof (C) == 1)
	    return strcspn(s, set);
	else
	    return wcscspn(s, set);
    };
    C *d = str + span(str);

    for (const auto *p = (const make_unsigned_t<C> *)d; *p; ) {
	size_t n;
	int v;

	// %00 stays literal: decoded strings never hold a NUL
	if (*p == '%' && p[1] && p[2] && (v = hexbyte(p[1], p[2])) > 0) {
	    *d++ = (C)v;
	    p += 3;
	} else {
	    *d++ = *p == '+' ? ' ' : (C)*p;
	    p++;
	}
	// adjacent escapes are common in dense input: avoid the scan
	if (*p == '%' || (plus && *p == '+'))
	    continue;
	n = span((const C *)p);
	if (d != (const C *)p)
	    memmove(d, p, n * sizeof (C));
	d += n;
	p += n;
    }
    *d = '\0';
    return (size_t)(d - str);
}

size_t URL::unescape(tchar *str, bool plus) { return decode(str, plus); }

#ifdef UNICODE
// narrow server data must not round trip through a wide conversion
size_t URL::unescape(char *str, bool plus) { return decode(str, plus); }
#endif

void URL::unescape(tstring &str, bool plus) {
    str.resize(unescape(str.data(), plus));
}

void HTTPHeaders::tappend(tstring &s, string_view sv) {
#ifdef UNICODE
    s += achartotstring(sv);
#else
    s += sv;
#endif
}

bool HTTPResponse::parsenum(string_view s, ulong &n, bool hex) {
    const char *end = s.data() + s.size();
    auto [p, ec] = from_chars(s.data(), end, n, hex ? 16 : 10);

    return ec == errc() && p == end;
}

bool HTTPResponse::parsestatus(string_view str, uint &code, bool &http11) {
    size_t pos = str.find(' ');
    auto digit = [&](size_t i) { return (uchar)(str[i] - '0') < 10; };

    if (!str.starts_with("HTTP/") || pos == string_view::npos ||
	(pos = str.find_first_not_of(" \t", pos)) == string_view::npos ||
	str.size() < pos + 3 || !digit(pos) || !digit(pos + 1) ||
	!digit(pos + 2))
	return false;
    http11 = str.compare(5, 3, "1.1") == 0;
    code = (uint)(str[pos] - '0') * 100 + (uint)(str[pos + 1] - '0') * 10 +
	(uint)(str[pos + 2] - '0');
    return code >= 100 && (str.size() == pos + 3 || str[pos + 3] == ' ');
}

// a caller supplied Host replaces the default
bool HTTPResponse::hashost(tstring_view hdrs) {
    for (;;) {
	if (hdrs.size() >= 5 && stringieq(hdrs.substr(0, 5), T("Host:")))
	    return true;

	const size_t pos = hdrs.find('\n');

	if (pos == hdrs.npos)
	    return false;
	hdrs.remove_prefix(pos + 1);
    }
}

shared_ptr<const HTTPProxy> HTTPProxy::make(const URL &url, tstring_view user,
    tstring_view pass) {
    auto p = make_shared<HTTPProxy>();

    if (user.empty()) {
	user = url.user();
	pass = url.pass();
    }
    if (url.prot() != T("http") || url.host().empty() ||
	!p->addr.set(url.host().c_str(), url.port()))
	return nullptr;
    if (!user.empty()) {
	const string cred = tstringtoastring(tstring(user) + T(":") +
	    tstring(pass));
	char *out;
	size_t outsz;

	base64encode(cred.data(), cred.size(), out, outsz);
	unique_ptr<char[]> enc(out);

	p->auth = "Basic ";
	for (const char c : string_view(out, outsz)) {
	    if (c != '\r' && c != '\n')		// wrapped every 60 characters
		p->auth += c;
	}
    }
    return p;
}

tstring HTTPResponse::absuri(string_view host, const tchar *path) {
    tstring s;

    if (path[0] == '*' && !path[1])
	return path;
    s = T("http://");
    s += astringtotstring(host);
    s += path;
    return s;
}

string HTTPResponse::authority(const tstring &host, uint port) {
    string h(tstringtoastring(host));

    if (h.contains(':'))
	h = format("[{}]", h);
    return format("{}:{}", h, port);
}

string HTTPResponse::authority(const Sockaddr &sa) {
    const tstring &req = sa.requestedhost();

    return authority(req.empty() ? sa.ip() : req, sa.port());
}

string HTTPResponse::connectreq(string_view authority, const HTTPProxy &p) {
    string s = format("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n", authority);

    if (!p.auth.empty())
	s += format("Proxy-Authorization: {}\r\n", p.auth);
    return s += "\r\n";
}

string HTTPResponse::hosthdr(const Sockaddr &sa) {
    tstring host = sa.str();		// never does a reverse DNS lookup

    if (sa.proto() == Sockaddr::UNIX)
	host = T("localhost");
    else if (sa.port() == 80)
	host.resize(host.size() - 3);	// strip ":80"
    return tstringtoastring(host);
}

string HTTPResponse::hosthdr(const tstring &name, const URL &url) {
    string host(tstringtoastring(name));

    if (host.contains(':'))
	host = format("[{}]", host);
    if (url.port() != (url.prot() == T("https") ? 443 : 80))
	host += format(":{}", (uint)url.port());
    return host;
}

string HTTPResponse::metrichost(const Sockaddr &sa) {
    const tstring &req = sa.requestedhost();

    if (const char *path = sa.path(); path && req.empty())
	return path;
    return tstringtoastring(req.empty() ? sa.ipstr() : req);
}

// RFC 9112 9.3.1: only idempotent requests may be retried after being sent
HTTPResponse::Method HTTPResponse::classify(tstring_view op) {
    static constexpr pair<tstring_view, Method> ops[] = {
	{T("GET"), {.idem = true}}, {T("POST"), {.length = true}},
	{T("HEAD"), {.head = true, .idem = true}},
	{T("PUT"), {.idem = true, .length = true}},
	{T("DELETE"), {.idem = true}}, {T("PATCH"), {.length = true}},
	{T("OPTIONS"), {.idem = true}}, {T("TRACE"), {.idem = true}}
    };

    for (const auto &[name, m] : ops) {
	if (op == name)
	    return m;
    }
    return {};
}

void HTTPResponse::timingkey(tstring &out, string_view verb, tstring_view id) {
    static constexpr tstring_view pfx = T("http::");

    out.resize_and_overwrite(pfx.size() + verb.size() + (id.empty() ? 0 :
	id.size() + 2), [verb, id](tchar *p, size_t n) {
	p = ranges::copy(pfx, p).out;
	for (const char c : verb)		// methods are ASCII
	    *p++ = (tchar)(c >= 'A' && c <= 'Z' ? c | 0x20 : c);
	if (!id.empty()) {
	    *p++ = '(';
	    p = ranges::copy(id, p).out;
	    *p = ')';
	}
	return n;
    });
}

// append small body, zeroing datasz, since a copy is faster than a second iovec
bool HTTPResponse::buildreq(string &out, tstring_view op, const tchar *path,
    string_view host, bool keep, bool length, const void *data,
    ulong &datasz) {
    const tstring_view hdrs(hstrm.str(), (size_t)hstrm.size());
    const tstring_view target(path);
    auto bad = [](tstring_view v) {
	static constexpr size_t block = 64;
	size_t i = 0;

	// reduce whole blocks so the compiler can vectorize long targets.
	for (; v.size() - i >= block; i += block) {
	    uchar mask = 0;

	    for (size_t j = 0; j < block; ++j) {
		const tchar c = v[i + j];

		// cppcheck-suppress bitwiseOnBoolean
		mask |= (uchar)((tuchar)c <= ' ' || c == 0x7f);
	    }
	    if (mask)
		return true;
	}
	for (; i < v.size(); ++i) {
	    const tchar c = v[i];

	    if ((tuchar)c <= ' ' || c == 0x7f)
		return true;
	}
	return v.empty();
    };
    // branch free so whole blocks vectorize; no blank, folded or bare CR/LF
    auto badhdrs = [](tstring_view v) {
	static constexpr size_t block = 64;
	const tchar *p = v.data();
	const size_t n = v.size();

	if (!n)
	    return false;
	if (p[0] == '\r' || p[0] == '\n' || !v.ends_with(T("\r\n")))
	    return true;
	for (size_t i = 0; i < n - 1; i += block) {
	    const size_t end = min(n - 1, i + block);
	    uchar mask = 0;

	    for (size_t j = i; j < end; ++j) {
		const tchar c = p[j], nc = p[j + 1];
		const bool cr = c == '\r', lf = c == '\n';

		mask |= (uchar)(((tuchar)c < ' ' && c != '\t' && !cr && !lf) ||
		    c == 0x7f || cr != (nc == '\n') ||
		    (lf && (nc == ' ' || nc == '\t' || nc == '\r')));
	    }
	    if (mask)
		return true;
	}
	return false;
    };

    const bool invalid = hdrbad || bad(op) || bad(target) ||
	badhdrs(hdrs) || ranges::any_of(host, [](char c) {
	return (uchar)c <= ' ' || c == 0x7f;
    });

    hdrbad = false;
    if (invalid) {
	hstrm.reset();
	sockerr = EINVAL;
	return false;
    }

#ifdef UNICODE
    const string wireop = wchartoastring(op), wirepath =
	wchartoastring(target), wirehdrs = wchartoastring(hdrs);
#else
    const string_view wireop = op, wirepath = target, wirehdrs = hdrs;
#endif
    static constexpr string_view chunkhdr = "Transfer-Encoding: chunked\r\n",
	closehdr = "Connection: close\r\n", crlf = "\r\n",
	hosthdr = "Host: ", lenhdr = "Content-Length: ",
	version = " HTTP/1.1\r\n";
    const bool chunked = datasz == Unknown, defhost = !hashost(hdrs);
    char lenbuf[24];
    const string_view len(lenbuf, !chunked && (datasz || length) ?
	(size_t)(to_chars(lenbuf, lenbuf + sizeof (lenbuf), datasz).ptr -
	lenbuf) : 0);
    const size_t need = wireop.size() + 1 + wirepath.size() + version.size() +
	(defhost ? hosthdr.size() + host.size() + crlf.size() : 0) +
	(chunked ? chunkhdr.size() : 0) + (len.empty() ? 0 : lenhdr.size() +
	len.size() + crlf.size()) + (keep ? 0 : closehdr.size()) +
	wirehdrs.size() + crlf.size();
    const bool copy = data && datasz && !chunked && need <= MaxCopy &&
	datasz <= MaxCopy - need;

    // one pass: no per-piece append capacity checks
    out.resize_and_overwrite(need + (copy ? datasz : 0), [&wireop, &wirepath,
	&wirehdrs, &host, &len, defhost, chunked, keep, copy, data,
	datasz](char *p, size_t n) {
	auto put = [&p](string_view v) { p = ranges::copy(v, p).out; };

	put(wireop);
	*p++ = ' ';
	put(wirepath);
	put(version);
	if (defhost) {
	    put(hosthdr);
	    put(host);
	    put(crlf);
	}
	if (chunked) {
	    put(chunkhdr);
	} else if (!len.empty()) {
	    put(lenhdr);
	    put(len);
	    put(crlf);
	}
	if (!keep)			// HTTP/1.1 keeps alive by default
	    put(closehdr);
	put(wirehdrs);
	put(crlf);
	if (copy)
	    put(string_view((const char *)data, datasz));
	return n;
    });
    hstrm.reset();
    if (chunked || copy)
	datasz = 0;
    return true;
}

// RFC 9112 6.3 body length. keep is whether the server allows reuse
HTTPResponse::Body HTTPResponse::framing(const HTTPHeaders &hdrs, uint sts,
    bool head, bool http11, bool &keep, ulong &len) {
    using enum Body;
    const bool nobody = head || sts == 204 || sts == 304 || sts / 100 == 1;
    bool close = false, keepalive = false, length = false;
    bool encoding = false, chunked = false, seenchunked = false;
    auto trim = [](tstring_view v) {
	v.remove_prefix(min(v.find_first_not_of(T(" \t")), v.size()));
	return v.substr(0, v.find_last_not_of(T(" \t")) + 1);
    };

    len = 0;
    for (const auto &h : hdrs.hdrs) {
	const tstring_view name(hdrs.buf.data() + h.name, h.val - h.name);
	tstring_view v(hdrs.buf.data() + h.val, h.vlen);

	if (stringieq(name, T("Connection"))) {
	    close |= hastoken(v, T("close"));
	    keepalive |= hastoken(v, T("keep-alive"));
	} else if (!nobody && stringieq(name, T("Content-Length"))) {
	    for (;;) {
		const size_t comma = v.find(',');
		const auto nstr = trim(v.substr(0, comma));
		ulong n;

#ifdef UNICODE
		const string bytes = wchartoastring(nstr);
#else
		const string_view bytes = nstr;
#endif
		if (!parsenum(bytes, n, false) || (length && len != n))
		    return Bad;
		if (n > MaxBody)
		    return Big;
		len = n;
		length = true;
		if (comma == v.npos)
		    break;
		v.remove_prefix(comma + 1);
	    }
	} else if (!nobody && stringieq(name, T("Transfer-Encoding"))) {
	    for (;;) {
		size_t i = 0;
		bool quoted = false;

		for (; i < v.size() && (quoted || v[i] != ','); ++i) {
		    if (quoted && v[i] == '\\' && i + 1 < v.size())
			++i;
		    else if (v[i] == '"')
			quoted = !quoted;
		}
		const auto coding = trim(v.substr(0, i));
		const size_t semi = coding.find(';');

		if (quoted || coding.empty())
		    return Bad;
		encoding = true;
		chunked = stringieq(trim(coding.substr(0, semi)), T("chunked"));
		if (chunked) {
		    if (seenchunked || semi != coding.npos)
			return Bad;
		    seenchunked = true;
		}
		if (i == v.size())
		    break;
		v.remove_prefix(i + 1);
	    }
	}
    }
    keep = sts != 101 && !close && (http11 || keepalive);
    if (nobody)
	return None;
    if (encoding) {
	if (chunked) {
	    keep &= !length;
	    return Chunked;
	}
    } else if (length) {
	return len ? Length : None;
    }
    keep = false;
    return Eof;
}

void HTTPHeaders::add(string_view hdr) {
    size_t colon = hdr.find(':');

    // folded headers are not supported
    if (!colon || colon == string_view::npos || hdr[0] == ' ' || hdr[0] == '\t')
	return;

    string_view name = hdr.substr(0, hdr.find_last_not_of(" \t", colon - 1) +
	1);
    string_view val = hdr.substr(colon + 1);

    val.remove_prefix(min(val.find_first_not_of(" \t"), val.size()));
    val = val.substr(0, val.find_last_not_of(" \t") + 1);

    Hdr h;

    h.name = (uint)buf.size();
    tappend(buf, name);
    h.val = (uint)buf.size();
    tappend(buf, val);
    h.vlen = (uint)buf.size() - h.val;
    buf.push_back('\0');
    hdrs.push_back(h);
}

ulong HTTPResponse::capfor(ulong need, bool exact) const {
    const ulong n = need + 1;

    return exact ? n : (max)({ n, min(cap * 2, MaxBody + 1), 12UL * 1024 });
}

void HTTPResponse::reset(void) {
    if (cap > MaxKeep) {
	free(result);
	result = nullptr;
	cap = 0;
    } else if (result) {
	*result = '\0';
    }
    reshdrs.clear();
    sz = 0;
    sockerr = 0;
    sts = 0;
}

bool HTTPResponse::resize(ulong newcap) {
    char *p = (char *)realloc(result, (size_t)newcap);

    if (!p) {
	free(result);
	sz = 0;
    }
    result = p;
    cap = p ? newcap : 0;
    return p;
}

template<class S> template<class G>
HTTPParser<S>::Step HTTPParser<S>::advance(HTTPResponse &r, bool head,
    G grow) {
    Step s;
    string_view v;
    long n;

    for (;;) {
	switch (phase) {
	case Status:
	    if ((s = nextline(v)) != Step::Done)
		return s;
	    if (!HTTPResponse::parsestatus(v, r.sts, http11))
		return fail(EPROTO);
	    phase = Headers;
	    break;
	case Headers:
	    if ((s = nextline(v)) != Step::Done)
		return s;
	    if (!v.empty()) {
		r.reshdrs.add(v);
	    } else if (r.sts / 100 == 1 && r.sts != 101) {
		r.reshdrs.clear();		// skip interim responses
		phase = Status;
	    } else {
		switch (HTTPResponse::framing(r.reshdrs, r.sts, head, http11,
		    reuse, remain)) {
		case HTTPResponse::Body::Bad:
		    return fail(EPROTO);
		case HTTPResponse::Body::Big:
		    return fail(EFBIG);
		case HTTPResponse::Body::None:
		    phase = Complete;
		    break;
		case HTTPResponse::Body::Length:
		    phase = Length;
		    if ((s = reserve(r, remain, grow)) != Step::Done)
			return s;
		    break;
		case HTTPResponse::Body::Chunked:
		    start(ChunkSize, 1024);
		    break;
		case HTTPResponse::Body::Eof:
		    phase = Eof;
		    break;
		}
	    }
	    break;
	case Length:
	case ChunkData:
	    while (remain) {
		if ((n = take(r, remain)) < 0)
		    return sockfail();
		if (!n)
		    return Step::Wait;
		remain -= (ulong)n;
	    }
	    if (phase == Length)
		phase = Complete;
	    else
		start(ChunkEnd, 2);
	    break;
	case Eof:
	    for (;;) {
		if (r.sz + 1 >= r.cap) {
		    if (r.sz >= MaxBody)
			return fail(EFBIG);
		    if ((s = reserve(r, r.sz + 1, grow)) != Step::Done)
			return s;
		}
		if ((n = take(r, r.cap - 1 - r.sz)) > 0)
		    continue;
		if (!n)
		    return Step::Wait;
		if (sock.err() != EOF)
		    return sockfail();
		break;
	    }
	    phase = Complete;
	    break;
	case ChunkSize: {
	    ulong len;

	    if ((s = nextline(v)) != Step::Done)
		return s;
	    v = v.substr(0, v.find_first_of("; \t"));	// drop extensions
	    if (!HTTPResponse::parsenum(v, len, true))
		return fail(EPROTO);
	    if (len > MaxBody - r.sz)
		return fail(EFBIG);
	    if (len) {
		remain = len;
		phase = ChunkData;
		if ((s = reserve(r, r.sz + len, grow)) != Step::Done)
		    return s;
	    } else {
		start(Trailers, MaxHdrs);
	    }
	    break;
	}
	case ChunkEnd:
	    if ((s = nextline(v)) != Step::Done)
		return s;
	    if (!v.empty())
		return fail(EPROTO);
	    start(ChunkSize, 1024);
	    break;
	case Trailers:
	    if ((s = nextline(v)) != Step::Done)
		return s;
	    if (v.empty())
		phase = Complete;
	    break;
	case Complete:
	    start(Status, MaxHdrs);
	    return Step::Done;
	}
    }
}

template<class S>
int HTTPParser<S>::fill(void) {
    // a write cannot make data readable so skip a read that must fail
    if (idle || emptied())
	return 0;

    const bool ok = sb.sgetc() != EOF;

    idle = emptied();
    return ok ? 1 : idle ? 0 : -1;
}

// a line without its terminator: in the buffer unless it spans reads
template<class S>
HTTPParser<S>::Step HTTPParser<S>::nextline(string_view &out) {
    if (!partial)
	line.clear();
    for (;;) {
	const string_view v = sb.avail();
	const size_t pos = v.find('\n');
	const size_t n = pos == v.npos ? v.size() : pos;

	if (n >= left)
	    return fail(EMSGSIZE);
	if (pos != v.npos) {
	    left -= n + 1;
	    if (partial) {
		line.append(v.data(), n);
		out = line;
		partial = false;
	    } else {
		out = v.substr(0, n);
	    }
	    sb.consume(n + 1);
	    if (!out.empty() && out.back() == '\r')
		out.remove_suffix(1);
	    return Step::Done;
	}
	line.append(v.data(), n);
	left -= n;
	sb.consume(n);
	partial = true;

	const int rc = fill();

	if (rc <= 0)
	    return rc ? sockfail() : Step::Wait;
    }
}

template<class S> template<class G>
HTTPParser<S>::Step HTTPParser<S>::reserve(const HTTPResponse &r, ulong need,
    G &grow) {
    if (r.result && r.cap > need)
	return Step::Done;

    const Step s = grow(r.capfor(need, phase == Length));

    if (s == Step::Proto)
	ecode = ENOMEM;
    return s;
}

template<class S>
void HTTPParser<S>::reset(void) {
    sb.reset();
    idle = partial = false;
    line.clear();
    start(Status, MaxHdrs);
}

// body bytes are read straight into the result once the buffer is empty
template<class S>
long HTTPParser<S>::take(HTTPResponse &r, ulong want) {
    const string_view v = sb.avail();
    long n;

    if (!v.empty()) {
	n = (long)min((ulong)v.size(), want);
	memcpy(r.result + r.sz, v.data(), (size_t)n);
	sb.consume((size_t)n);
    } else if (emptied() && phase != Eof) {
	return 0;	// only a read can see the end of an Eof body
    } else if ((n = sock.read(r.result + r.sz, (uint)min(want,
	(ulong)INT_MAX))) <= 0) {
	return n;
    }
    r.sz += (ulong)n;
    r.result[r.sz] = '\0';		// reserve() left room
    return n;
}

HTTPClient::~HTTPClient() {
    parser.reset();
}

bool HTTPClient::close(void) {
    streaming = false;
    parser.reset();
    return sock.close();
}

bool HTTPClient::connect(Socket &s, bool keepalive) {
    Sockaddr sa(Sockaddr::UNSPEC);

    if (!s.open() || !s.peername(sa))
	return false;
    ka = keepalive;
    setpeer(sa);
    shared = true;
    sock = s;
    setup();
    dlogd(Log::mod(T("http")), Log::cmd(T("connect")), Log::kv(T("fd"),
	s.fd()));
    return true;
}

bool HTTPClient::connect(const URL &url, bool keepalive, uint to) {
    const tstring name(hostname(url));
    const auto proto = url.port() ? Sockaddr::TCP : Sockaddr::UNIX;
    Sockaddr sa(proto);

    https = url.prot().starts_with(T("https"));
    if (https && !wantstls()) {
	sockerr = EPROTONOSUPPORT;
	return false;
    }
    if (name.empty() || !sa.set(name.c_str(), url.port(), proto)) {
	sockerr = EADDRNOTAVAIL;
	return false;
    }
    if (!dial(sa, keepalive, to))
	return false;
    if (url.port())
	hostval = hosthdr(name, url);
    return true;
}

bool HTTPClient::dial(const Sockaddr &sa, bool keepalive, uint to) {
    const bool same = sa == addr && sa.requestedhost() == addr.requestedhost();
    timing_t begin;
    bool ok;

    ka = keepalive;
    cto = to;
    if (same && sock.open())
	return true;
    if (!same || hostval.empty())
	setpeer(sa);
    if (shared) {
	sock = SOCK_INVALID;
	shared = false;
    } else {
	sock.close();
    }
    begin = Timing::now();
    if ((ok = sock.connect(proxied() ? prox->addr : addr, to)) == true) {
	setup();
	if (!(ok = onconnect()))
	    sockerr = sock.err() ? sock.err() : EPROTO;
    } else {
	sockerr = sock.err();
    }
    dtiming.record(ckey, begin);	// with any TLS handshake
    if (ok) {
	dlogd(Log::mod(T("http")), Log::cmd(T("connect")),
	    Log::kv(T("addr"), addr.ipstr()));
	return true;
    }
    dlogi(Log::mod(T("http")), Log::cmd(T("connect")), Log::kv(T("addr"),
	addr.str()), Log::error(sock.errstr()));
    close();
    return false;
}

void HTTPClient::setpeer(const Sockaddr &sa) {
    const auto &host = sa.requestedhost();

    if (host != addr.requestedhost() || (host.empty() ? sa != addr :
	sa.port() != addr.port()))
	own.clear();
    addr = sa;
    hostval = hosthdr(addr);
}

HTTPClient::Step HTTPClient::receive(bool head, bool &keep) {
    const Step s = parser.advance(*this, head, [this](ulong newcap) {
	return resize(newcap) ? Step::Done : Step::Proto;
    });

    if (s == Step::Done)
	keep = parser.keep() && ka && !parser.buffered();
    else
	sockerr = parser.err();
    return s;
}

bool HTTPClient::send(tstring_view op, const tchar *path, const void *data,
    ulong datasz, const msghdr *msgh) {
    const Method m = classify(op);
    const ulong bodysz = datasz;
    ullong sentbody = 0;
    tstring abs;
    const timing_t issued = Timing::now();
    timing_t begin = 0;
    bool keep = false;
    bool ret = false;

    if (streaming)
	close();
    reset();
    path = target(abs, path);
    if (!buildreq(req, op, path, hostval, ka, m.length, msgh ? nullptr :
	data, datasz))
	return false;

    const bool head = m.head;
    if (datasz > SIZE_MAX - req.size()) {
	sockerr = EOVERFLOW;
	return false;
    }
    const size_t headersz = req.size() -
	(bodysz == Unknown ? 0 : bodysz - datasz);

    for (bool first = true; sock.open() || (!msgh && dial(addr, ka, cto));
	first = false) {
	const bool retry = first && ka && !msgh;
	const bool idem = retry && m.idem;
	const bool timed = idem && rto > 200;
	const msec_t start = timed ? mticks() : 0;
	size_t off = 0;
	bool sent = true;

	begin = Timing::now();		// after any connect
	if (msgh) {
#ifdef _WIN32
	    sent = false;
	    sock.err(EOPNOTSUPP);
#else
	    iovec iov[2] = { { (void *)req.data(), req.size() },
		{ (void *)data, datasz } };
	    msghdr msg = *msgh;

	    msg.msg_iov = iov;
	    msg.msg_iovlen = datasz ? 2 : 1;
	    const ssize_t n = sock.sendmsg(msg);

	    sent = n > 0;
	    off = sent ? (size_t)n : 0;
#endif
	}
	if (sent)
	    sent = transmit(req, data, datasz, off);
	sentbody += off - min(off, headersz);
	if (sent) {
	    const Step step = receive(head, keep);

	    ret = step == Step::Done;
	    if (step != Step::Sock || sts)
		break;
	} else {
	    sockerr = sock.err();
	}
	// TLS can send bytes before reporting any write progress.
	const bool again = retry && (sent ? timed && mticks() - start <
	    rto - 200 : idem || (!off && !sock.layer()));

	close();
	if (again) {
	    dlogd(Log::mod(T("http")), Log::cmd(T("reconnect")),
		Log::kv(T("addr"), addr.ipstr()));
	    dtiming.add(rkey, 0);
	    continue;
	}
	dlogn(Log::mod(T("http")), Log::cmd(T("disconnect")),
	    Log::kv(T("addr"), addr.ipstr()));
	break;
    }
    if (sts)
	dlogd(Log::mod(T("http")), Log::kv(T("addr"), addr.ipstr()),
	    Log::kv(T("path"), path), Log::kv(T("sts"), sts));
    if (ret)
	sockerr = 0;
    else if (!sockerr)
	sockerr = sock.err();
    if ((!keep && !msgh) || !ret)
	close();
    timed(begin, issued, sentbody);
    return ret;
}

bool HTTPClient::sendbegin(tstring_view op, const tchar *path) {
    tstring abs;
    ulong len = Unknown;

    if (streaming)
	close();
    reset();
    path = target(abs, path);
    if (!buildreq(req, op, path, hostval, ka, classify(op).length, nullptr,
	len))
	return false;
    if (!sock.open() && !dial(addr, ka, cto))
	return false;
    vsent = 0;
    vstart = Timing::now();
    streaming = parser.buf().write(req.data(), (streamsize)req.size()) ==
	(streamsize)req.size();
    if (!streaming)
	close();
    return streaming;
}

bool HTTPClient::sendchunk(const iovec *iov, int cnt) {
    auto &sb = parser.buf();
    char hdr[24];
    ulong total = 0;

    if (!streaming)
	return false;
    for (int i = 0; i < cnt; i++)
	total += (ulong)iov[i].iov_len;
    if (!total)		// would end the body
	return true;

    char *p = to_chars(hdr, hdr + sizeof (hdr) - 2, total, 16).ptr;
    bool ok;

    *p++ = '\r';
    *p++ = '\n';
    ok = sb.write(hdr, p - hdr) == p - hdr;
    for (int i = 0; ok && i < cnt; i++) {
	const auto n = (streamsize)iov[i].iov_len;

	ok = sb.write(iov[i].iov_base, n) == n;
    }
    if (ok && sb.write("\r\n", 2) == 2 && !sb.sync()) {
	vsent += total;
	return true;
    }
    sendfail();
    return false;
}

// keep an early server response, else the write error
void HTTPClient::sendfail(void) {
    const int e = sock.err();
    bool keep;

    streaming = false;
    parser.buf().reset();	// a read needs the put area empty
    if ((e == EPIPE || e == ECONNRESET) && receive(false, keep) == Step::Done) {
	sockerr = 0;
    } else {
	sockerr = e;
	sts = 0;
    }
    sock.close();
    timed(vstart, vstart, vsent);
}

bool HTTPClient::sendend(void) {
    auto &sb = parser.buf();
    bool keep = false;

    if (!streaming)
	return sts && !sockerr;
    if (sb.write("0\r\n\r\n", 5) != 5 || sb.sync()) {
	sendfail();
	return sts && !sockerr;
    }
    streaming = false;
    if (receive(false, keep) == Step::Done) {
	sockerr = 0;
	if (!keep)
	    sock.close();
    } else {
	sock.close();
    }
    timed(vstart, vstart, vsent);
    return !sockerr;
}

void HTTPClient::metrics(PrometheusWriter &w) const {
    const string host(metrichost(addr)), port(to_string((uint)addr.port()));

    own.report(w, "http_client", {{"server_address", host},
	{"server_port", port}});
}

void HTTPClient::timed(timing_t begin, timing_t start, ullong reqsz) {
    timing_t now;

    if (begin) {
	timingkey(vkey, string_view(req).substr(0, req.find(' ')), tid);
	now = dtiming.record(vkey, begin);
    } else {
	now = Timing::now();
    }
    sink->record(sockerr ? 0 : sts, now - start, reqsz, sockerr ? 0 : sz);
}

void HTTPClient::setup(void) {
    streaming = false;
    sock.nodelay(true);
    sock.rtimeout(rto);
    sock.wtimeout(wto);
    parser.reset();
}

const tchar *HTTPClient::target(tstring &abs, const tchar *path) {
    if (!absolute())
	return path;
    if (!prox->auth.empty())
	header(T("Proxy-Authorization"), astringtotstring(prox->auth));
    abs = absuri(hostval, path);
    return abs.c_str();
}

// req may hold a request built before this connect
bool HTTPClient::tunnel(void) {
    const string cmd = connectreq(authority(addr), *prox);
    size_t off = 0;
    bool keep;

    if (!transmit(cmd, nullptr, 0, off))
	return false;
    reset();
    if (receive(true, keep) == Step::Done) {
	if (sts / 100 == 2)
	    return true;
	sock.err(sts == 407 ? EACCES : ECONNREFUSED);	// status() has the reply
    } else {
	sock.err(sockerr);
    }
    return false;
}

bool HTTPClient::transmit(string_view hdr, const void *data, ulong datasz,
    size_t &off) {
    const size_t hsz = hdr.size();
    const size_t total = hsz + datasz;

    while (off < total) {
	const size_t h = off < hsz ? min(hsz - off, (size_t)INT_MAX) : 0;
	ssize_t n;

	if (h && datasz && h == hsz - off && h < (size_t)INT_MAX) {
	    iovec iov[2];

	    iov[0].iov_base = (char *)hdr.data() + off;	// NOSONAR
	    iov[0].iov_len = (iovlen_t)h;
	    iov[1].iov_base = (char *)data;
	    iov[1].iov_len = (iovlen_t)min((size_t)datasz, (size_t)INT_MAX - h);
	    n = sock.writev(iov, 2);
	} else if (h) {
	    n = sock.write(hdr.data() + off, (uint)h);
	} else {
	    const size_t done = off - hsz;

	    n = sock.write((const char *)data + done,
		(uint)min(datasz - (ulong)done, (ulong)INT_MAX));
	}
	if (n <= 0)
	    return false;
	off += (size_t)n;
    }
    return true;
}

void AsyncHTTPClient::Request::result_grow(DispatchCallback cb, ulong newcap) {
    resize(newcap);
    cb();
}

void AsyncHTTPClient::Request::send(DispatchCallback cb, AsyncHTTPClient &c,
    tstring_view op, const tchar *path, const void *data, ulong len) {
    if (!prepare(cb, c, op, path, data, len)) {
	cb.ready();
	return;
    }
    c.acquire();
    c.submit(*this);
}

bool AsyncHTTPClient::Request::prepare(DispatchCallback cb, AsyncHTTPClient &c,
    tstring_view op, const tchar *path, const void *data, ulong len) {
    const Method m = classify(op);
    tstring abs;

    bodysz = datasz = len;
    sentbody = 0;
    caller = cb;
    client = &c;
    datap = data;
    attempts = 0;
    ++gen;
    dialfail = uncertain = false;
    written = 0;
    reset();
    if (const auto p = c.absolute()) {
	if (!p->auth.empty())
	    header(T("Proxy-Authorization"), astringtotstring(p->auth));
	abs = absuri(c.host, path);
	path = abs.c_str();
    }
    if (!buildreq(req, op, path, c.host, true, m.length, data, datasz)) {
	caller = {};
	return false;
    }
    headreq = m.head;
    idem = m.idem;
    return true;
}

AsyncHTTPClient::AsyncHTTPClient(IOSocket *s, const Sockaddr &sa): addr(sa),
    host(HTTPResponse::hosthdr(sa)), intake(*new Intake(*s, *this)),
    parser(*s), sock(*s) {}

AsyncHTTPClient::AsyncHTTPClient(IOSocket *s, Resolver &r, const URL &url):
    name(HTTPResponse::hostname(url)), host(HTTPResponse::hosthdr(name, url)),
    intake(*new Intake(*s, *this)), parser(*s), port(url.port()), sock(*s) {
    dns = make_unique<Resolver::Addr>(intake, r);
}

void AsyncHTTPClient::abort(Request &r) {
    {
	FastSpinLocker lkr(ablck);

	aborts.emplace_back(&r, r.gen);
    }
    intake.ready(Intake::aborted);
}

// pointers are compared before use: a completed request may be gone
void AsyncHTTPClient::aborted(void) {
    vector<pair<Request *, uint>> list;
    const bool added = intake_all();

    {
	FastSpinLocker lkr(ablck);

	list.swap(aborts);
    }
    for (const auto &[r, g] : list) {
	if (const auto it = ranges::find(wq, r); it != wq.end()) {
	    if (r->gen == g) {
		wq.erase(it);
		complete(*r, ETIMEDOUT, Timing::now(), true);
	    }
	} else if (const auto rit = ranges::find(rq, r); rit != rq.end() &&
	    r->gen == g) {
	    dlogi(Log::mod(T("http")), Log::cmd(T("abort")), Log::kv(T("addr"),
		addr.ipstr()));
	    rq.erase(rit);
	    complete(*r, ETIMEDOUT, Timing::now(), true);
	    // its response may still arrive: pipelined requests replay
	    down(ECONNABORTED, Down::Resend);
	}
    }
    if (added && state == Open && !growing)
	io(false);
}

AsyncHTTPClient::Flow AsyncHTTPClient::bad(int err) {
    Request &r = *rq.front();

    dlogi(Log::mod(T("http")), Log::cmd(T("response")), Log::kv(T("addr"),
	addr.ipstr()), Log::error(err == EOF ? tstring(T("EOF")) :
	tstring(tstrerror(err))));
    rq.pop_front();
    down(err, Down::Resend);
    complete(r, err);
    return Flow::Stop;
}

// the Request can be reused or destroyed as soon as it has been completed
void AsyncHTTPClient::complete(Request &r, int err, timing_t now, bool
    noresend) {
    sink->record(err ? 0 : r.sts, now - r.queued,
	r.sentbody + r.bodyprogress(), err ? 0 : r.sz);
    release();
    r.sockerr = err;
    if (!noresend && r.resend())
	return;

    const DispatchCallback co = exchange(r.caller, {});

    if (!co.object()->grouped(sock)) {
	if (inio)			// never inside the caller's submit()
	    co.object()->call(co.callback());
	else
	    co.ready();
	return;
    }
    // a caller in this group runs now and its resubmit skips the intake
    const DispatchObj *pc = incaller.load(memory_order_relaxed);
    const Thread *pt = inthread.load(memory_order_relaxed);

    incaller.store(co.object(), memory_order_relaxed);
    inthread.store(Thread::current(), memory_order_relaxed);
    co();
    incaller.store(pc, memory_order_relaxed);
    inthread.store(pt, memory_order_relaxed);
}

void AsyncHTTPClient::connect(void) {
    via = proxyptr();
    state = Connecting;
    cstart = Timing::now();
    if (via) {
	if (dns)	// TLS through the tunnel names the origin
	    addr.requestedhost(name);
	sock.connect(via->addr, cto);
    } else if (dns) {
	dns->lookup({ intake, Intake::resolved }, tstringtoastring(name), port);
    } else {
	sock.connect(addr, cto);
    }
}

void AsyncHTTPClient::connected(void) {
    int e = 0;

    if (state != Connecting)
	return;
    if (sock.reason() == DispatchTimeout) {
	e = ETIMEDOUT;
    } else {
	if (!sock.getsockopt(SOL_SOCKET, SO_ERROR, e))
	    e = sock.err();
	if (!e && sock.error())
	    e = sock.err() ? sock.err() : ECONNRESET;
    }
    if (e) {
	dialfail(T("connect"), e, e == ETIMEDOUT ? tstring(T("timeout")) :
	    tstring(tstrerror(e)));
	return;
    }
    (void)sock.nodelay(true);
    (void)sock.setsockopt(SOL_SOCKET, SO_KEEPALIVE, true);
    if (via && wantstls())
	tunnel();
    else
	upgrade();
}

void AsyncHTTPClient::dialfail(const tchar *cmd, int e, const tstring &why) {
    cstart = dtiming.record(ckey, cstart);
    dlogi(Log::mod(T("http")), Log::cmd(cmd), Log::kv(T("addr"), addr.str()),
	Log::error(why));
    if (!via && dns && ++dialed < dns->addresses().size()) {
	sock.cancel();
	(void)sock.close();
	addr = dns->addresses()[dialed];
	sock.connect(addr, cto);
	return;
    }
    down(e, Down::Fail);
}

// RFC 5891: DNS, Host and SNI need the A-label form of an IDN
tstring HTTPResponse::hostname(const URL &url) {
    const tstring &h = url.host();

    if (ranges::none_of(h, [](tchar c) { return (tuchar)c >= 0x80; }))
	return h;
    return astringtotstring(Resolver::domain_to_ace(tstringtoastring(h)));
}

void AsyncHTTPClient::opened(void) {
    dtiming.record(ckey, cstart);	// with any TLS handshake
    state = Open;
    parser.reset();
    dlogd(Log::mod(T("http")), Log::cmd(T("connect")), Log::kv(T("addr"),
	addr.ipstr()));
    io();
}

void AsyncHTTPClient::resolved(void) {
    const int e = dns->err();

    if (e) {
	dlogi(Log::mod(T("http")), Log::cmd(T("resolve")), Log::kv(T("host"),
	    name), Log::error(tstrerror(e)));
	down(e, Down::Fail);
	return;
    }
    dialed = 0;
    addr = dns->addresses()[0];
    sock.connect(addr, cto);
}

void AsyncHTTPClient::shake(void) {
    int e;

    if (state != Connecting)
	return;
    if (sock.reason() == DispatchTimeout) {
	e = ETIMEDOUT;
    } else if (sock.error()) {
	e = sock.err() ? sock.err() : ECONNRESET;
    } else {
	const int ret = sock.handshake(IOSocket::onshake, cto);

	if (ret > 0)
	    opened();
	if (ret >= 0)
	    return;
	e = sock.err() ? sock.err() : EPROTO;
    }
    dialfail(T("handshake"), e, e == ETIMEDOUT ? tstring(T("timeout")) :
	sock.errstr());
}

void AsyncHTTPClient::down(int err, Down how) {
    deque<Request *> all(rq), dead;
    const bool dialing = state == Connecting;

    all.insert(all.end(), wq.begin(), wq.end());
    rq.clear();
    wq.clear();
    sock.cancel();
    (void)sock.close();
    state = Closed;
    growing = tunneling = false;
    parser.reset();
    for (size_t i = 0; i < all.size(); i++) {
	Request *r = all[i];
	const bool retry = how == Down::Retry && i == 0;

	if (how == Down::Fail || (retry && r->attempts) || !r->replayable()) {
	    dead.push_back(r);
	} else {
	    if (retry)
		++r->attempts;
	    if (r->written) {
		r->sentbody += r->bodyprogress();
		r->start = Timing::now();
		r->written = 0;
	    }
	    r->reset();
	    wq.push_back(r);
	    dtiming.add(rkey, 0);
	}
    }
    if (!wq.empty())
	connect();
    for (Request *r : dead) {
	r->dialfail = dialing;
	complete(*r, err);
    }
}

void AsyncHTTPClient::drain(void) {
    if (intake_all() && state == Open && !growing)
	io(false);
    if (!pending)
	delete this;
}

void AsyncHTTPClient::enqueue(Request &r) {
    wq.push_back(&r);
    if (state == Closed)
	connect();
}

bool AsyncHTTPClient::intake_all(void) {
    Request *r = inbox.exchange(nullptr, memory_order_acquire);
    Request *fifo = nullptr;
    const bool added = r != nullptr;

    while (r) {
	Request *n = r->qnext;

	r->qnext = fifo;
	fifo = r;
	r = n;
    }
    for (r = fifo; r; r = fifo) {
	fifo = r->qnext;
	enqueue(*r);
    }
    return added;
}

AsyncHTTPClient::Flow AsyncHTTPClient::finish(Request &r) {
    // an early reply leaves the rest of the body unsendable
    const bool keep = parser.keep() && !r.unsent();
    timing_t now;

    rq.pop_front();
    Request::timingkey(vkey, string_view(r.req).substr(0, r.req.find(' ')),
	tid);
    // a pipelined request's round trip starts after the prior response
    now = dtiming.record(vkey, r.start);
    if (!rq.empty() && !rq.front()->unsent())
	rq.front()->start = now;
    complete(r, 0, now);
    if (keep)
	return Flow::Ok;
    // the server will not answer any pipelined requests
    down(EOF, Down::Resend);
    return Flow::Stop;
}

void AsyncHTTPClient::grown(void) {
    if (!growing)
	return;
    growing = false;
    if (inreserve)
	return;
    if (Request &r = *rq.front(); !r.result) {
	r.sz = r.cap = 0;
	(void)bad(ENOMEM);
    } else {
	io();
    }
}

void AsyncHTTPClient::io(bool event) {
    using enum Flow;
    Flow w;

    if (tunneling) {
	tunneled();
	return;
    }
    if (state != Open || growing)
	return;
    if (event && sock.reason() == DispatchTimeout) {
	dlogi(Log::mod(T("http")), Log::cmd(T("timeout")), Log::kv(T("addr"),
	    addr.ipstr()));
	down(ETIMEDOUT, Down::Fail);
	return;
    }
    if (event && sock.reason() != DispatchNone)
	parser.wake();
    for (;;) {
	const size_t pipelined = rq.size();

	if ((w = writeall()) == Stop || readall() == Stop ||
	    growing)
	    return;
	// an empty rq means a callback queued more that can be written now
	if (wq.empty() || w == Wait || (!rq.empty() && rq.size() >=
	    pipelined))
	    break;
    }

    const ulong tmt = rq.empty() && wq.empty() ? DispatchTimer::DSP_NEVER :
	rto.load();

    if (w == Wait)
	sock.rwable(IOSocket::onio, tmt);
    else
	sock.readable(IOSocket::onio, tmt);
}

void AsyncHTTPClient::metrics(PrometheusWriter &w) const {
    const string saddr(name.empty() ? Request::metrichost(addr) :
	tstringtoastring(name));
    const string sport(to_string((uint)(name.empty() ? addr.port() :
	port)));

    own.report(w, "http_client", {{"server_address", saddr},
	{"server_port", sport}});
}

AsyncHTTPClient::Flow AsyncHTTPClient::readall(void) {
    using enum Flow;
    Flow f;

    while (!rq.empty()) {
	Request &r = *rq.front();

	switch (parser.advance(r, r.headreq, [this, &r](ulong newcap) {
	    return reserve(r, newcap); })) {
	case Step::Done:
	    if ((f = finish(r)) != Ok)
		return f;
	    break;
	case Step::Wait:
	    return Wait;
	case Step::Proto:
	    return bad(parser.err());
	case Step::Sock:
	    down(parser.err(), Down::Retry);
	    return Stop;
	}
    }
    // idle: unsolicited data is an error and a read error means it closed
    const int n = parser.buffered() ? 1 : parser.fill();

    if (n)
	down(n > 0 ? EPROTO : sock.err(), Down::Retry);
    return n ? Stop : Wait;
}

AsyncHTTPClient::Step AsyncHTTPClient::reserve(Request &r, ulong newcap) {
    using enum Step;

    r.cap = newcap;
    growing = inreserve = true;
    r.result_grow({ sock, IOSocket::ongrown }, newcap);
    inreserve = false;
    // cppcheck-suppress knownConditionTrueFalse
    if (growing)
	return Wait;				// subclass is allocating
    if (r.result)
	return Done;
    r.sz = r.cap = 0;
    return Proto;
}

void AsyncHTTPClient::submit(Request &r) {
    Request *head;

    r.queued = r.start = Timing::now();
    if (incaller.load(memory_order_relaxed) == r.caller.object() &&
	inthread.load(memory_order_relaxed) == Thread::current()) {
	enqueue(r);
	return;
    }
    head = inbox.load(memory_order_relaxed);
    do {
	r.qnext = head;
    } while (!inbox.compare_exchange_weak(head, &r, memory_order_release,
	memory_order_relaxed));
    // an idle client writes on this thread, saving a worker handoff
    if (!head)
	intake.call(Intake::drain);
}

void AsyncHTTPClient::tunnel(void) {
    const string cmd = HTTPResponse::connectreq(name.empty() ?
	HTTPResponse::authority(addr) : HTTPResponse::authority(name, port),
	*via);
    iovec iov;

    iov.iov_base = (char *)cmd.data();		// NOSONAR
    iov.iov_len = (iovlen_t)cmd.size();
    if (sock.writev(&iov, 1) != (ssize_t)cmd.size()) {	// a new socket
	dialfail(T("tunnel"), sock.err() ? sock.err() : EPROTO, sock.errstr());
	return;
    }
    reply = make_unique<Reply>();
    tunneling = true;
    parser.reset();
    sock.readable(IOSocket::onio, cto);
}

void AsyncHTTPClient::tunneled(void) {
    int e;

    if (sock.reason() == DispatchTimeout) {
	e = ETIMEDOUT;
    } else if (sock.error()) {
	e = sock.err() ? sock.err() : ECONNRESET;
    } else {
	if (sock.reason() != DispatchNone)
	    parser.wake();

	const Step s = parser.advance(*reply, true, [this](ulong newcap) {
	    return reply->grow(newcap) ? Step::Done : Step::Proto;
	});

	if (s == Step::Wait) {
	    sock.readable(IOSocket::onio, cto);
	    return;
	}

	const uint sts = reply->status();

	reply = nullptr;
	if (s == Step::Done) {
	    tunneling = false;
	    if (sts / 100 == 2) {
		upgrade();
		return;
	    }
	    e = sts == 407 ? EACCES : ECONNREFUSED;
	} else {
	    e = parser.err();
	}
    }
    tunneling = false;
    dialfail(T("tunnel"), e, e == ETIMEDOUT ? tstring(T("timeout")) :
	tstring(tstrerror(e)));
}

void AsyncHTTPClient::upgrade(void) {
    if (!onconnect(sock))
	dialfail(T("connect"), EPROTO, sock.errstr());
    else if (sock.layer())
	shake();
    else
	opened();
}

// a request joins rq once partly sent so an early reply, as to a refused
// upload, is parsed instead of seen as unsolicited
AsyncHTTPClient::Flow AsyncHTTPClient::writeall(void) {
    iovec iov[2 * MaxPipeline];

    for (;;) {
	Request *part = rq.empty() || !rq.back()->unsent() ? nullptr :
	    rq.back();
	// limit the requests that must be resent if the server closes
	const size_t count = part && !part->idem ? 0 : min(wq.size(),
	    MaxPipeline - rq.size());
	int cnt = 0;
	size_t total = 0;
	auto add = [&](const Request &r) {
	    auto put = [&](const void *p, size_t len) {
		iov[cnt].iov_base = (char *)p;	// NOSONAR
		iov[cnt++].iov_len = (iovlen_t)len;
		total += len;
	    };
	    ulong off = r.written;

	    if (off < r.req.size()) {
		put(r.req.data() + off, r.req.size() - off);
		off = 0;
	    } else {
		off -= (ulong)r.req.size();
	    }
	    if (r.datasz > off)
		put((const char *)r.datap + off, r.datasz - (size_t)off);
	};

	if (part)
	    add(*part);
	for (size_t i = 0; i < count; i++) {
	    const Request &r = *wq[i];

	    // RFC 9112 9.3.2: a non-idempotent request is not pipelined
	    if (!r.idem && (i || !rq.empty()))
		break;
	    add(r);
	    if (!r.idem)
		break;
	}
	if (!cnt)
	    return Flow::Ok;

	Request &oldest = part ? *part : *wq.front();

	// A TLS write can send bytes before reporting progress.
	if (!oldest.idem && sock.layer())
	    oldest.uncertain = true;

	const ssize_t n = sock.writev(iov, cnt);

	if (n < 0) {
	    down(sock.err(), Down::Retry);
	    return Flow::Stop;
	}

	size_t left = part ? sent(*part, (size_t)n) : (size_t)n;

	while (left) {
	    Request &r = *wq.front();

	    wq.pop_front();
	    rq.push_back(&r);
	    left = sent(r, left);
	}
	if ((size_t)n < total)
	    return Flow::Wait;
    }
}

// returns the n bytes not consumed by r
size_t AsyncHTTPClient::sent(Request &r, size_t n) {
    const ulong len = min((ulong)n, r.unsent());

    if (!r.written && len)
	r.start = dtiming.record(wkey, r.start);
    r.written += len;
    return n - len;
}

time_t parse_date(const tchar *hdr, int adjhr, int adjmin) {
    static constexpr tstring_view months =
	T("janfebmaraprmayjunjulaugsepoctnovdec");
    static constexpr struct { tstring_view name; int hour; } zones[] = {
	{ T("EDT"), -4 }, { T("EST"), -5 }, { T("CDT"), -5 }, { T("CST"), -6 },
	{ T("MDT"), -6 }, { T("MST"), -7 }, { T("PDT"), -7 }, { T("PST"), -8 }
    };
    int day = 0, mon = 0, year = -1, hour = 12, min = 0, sec = 0, off = 0;
    bool timed = false;
    auto num = [](const tchar *&p) {
	int n = 0;

	for (; istdigit(*p); ++p)
	    n = n < 100000 ? n * 10 + *p - '0' : n;
	return n;
    };

    // accept RFC 1123/822, RFC 850 and asctime dates: fields are recognized
    // by type so day names, commas, dashes and comments are simply skipped
    for (const tchar *p = hdr; *p; ) {
	const tchar *s = p;

	if (istdigit(*p)) {
	    int n = num(p);
	    size_t len = (size_t)(p - s);

	    if (*p == ':' && !timed) {
		timed = true;
		hour = n;
		min = num(++p);
		if (*p == ':')
		    sec = num(++p);
	    } else if (!day) {
		day = n;
	    } else if (year < 0) {
		year = len >= 4 ? n : len == 3 || n >= 70 ? n + 1900 : n + 2000;
	    }
	} else if (istalpha(*p)) {
	    while (istalpha(*p))
		++p;

	    size_t len = (size_t)(p - s);
	    if (!mon && len >= 3) {
		for (size_t i = 0; i < months.size(); i += 3) {
		    if (!tstrnicmp(s, months.data() + i, 3)) {
			mon = (int)i / 3 + 1;
			break;
		    }
		}
	    }
	    if (!timed)
		continue;
	    if (len == 2 && (!tstrnicmp(s, T("AM"), 2) ||
		!tstrnicmp(s, T("PM"), 2))) {
		if (hour <= 12)
		    hour = hour % 12 + (totupper(*s) == 'P' ? 12 : 0);
	    } else if (len == 1) {
		// military zone
		tchar z = (tchar)totupper(*s);

		off = (z < 'J' ? z - 'A' + 1 : z < 'N' ? z - 'A' : z < 'Z' ?
		    'M' - z : 0) * 60;
	    } else {
		for (const auto &z : zones) {
		    if (len == 3 && !tstrnicmp(s, z.name.data(), 3))
			off = z.hour * 60;
		}
	    }
	} else if (timed && (*p == '+' || *p == '-') && istdigit(p[1])) {
	    bool neg = *p++ == '-';

	    s = p;
	    off = num(p);
	    off = p - s <= 2 ? off * 60 : off / 100 * 60 + off % 100;
	    if (neg)
		off = -off;
	} else if (*p == '(') {
	    // skip nested comment
	    for (int depth = 0; *p; ) {
		if (*p == '(')
		    ++depth;
		else if (*p == ')')
		    --depth;
		++p;
		if (!depth)
		    break;
	    }
	} else {
	    ++p;
	}
    }
    if (!day || !mon || year < 0 || year > 9999 || hour > 23 || min > 59 ||
	sec > 60)
	return 0;

    namespace chr = std::chrono;
    chr::year_month_day ymd(chr::year(year) / chr::month((uint)mon) /
	chr::day((uint)day));

    if (!ymd.ok())
	return 0;
    return (chr::sys_days(ymd) + chr::hours(hour + adjhr) +
	chr::minutes(min - off + adjmin) + chr::seconds(sec)).
	time_since_epoch().count();
}
