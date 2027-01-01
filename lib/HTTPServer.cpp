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
#include <algorithm>
#include <chrono>
#include <ctime>
#include <format>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef _WIN32
#ifdef __linux__
#include <sys/sendfile.h>
#endif
#endif
#include "HTTPClient.h"
#include "HTTPServer.h"
#include "Log.h"
#include "Timing.h"

static constexpr size_t MaxArgs = 1000;		// query or form fields
static constexpr ulong MaxHdrs = 64UL * 1024;	// request + header bytes
static constexpr size_t MaxHdrCount = 100;
static constexpr ulong MaxBody = 256UL * 1024 * 1024;
static constexpr ulong MaxChunkLine = 1024;
static constexpr ulong MaxRead = 64UL * 1024;	// larger files stream
static constexpr char CRLF[] = "\r\n";

bool HTTPServerSocket::date;
atomic_bool HTTPServerSocket::paused;

static struct {
    atomic<uint64_t> accepted, conns;
    PrometheusHTTPStats requests;
} stats;

string_view HTTPServerSocket::statusmsg(uint sts) {
    switch (sts) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 203: return "Non-Authoritative Information";
    case 204: return "No Content";
    case 205: return "Reset Content";
    case 206: return "Partial Content";
    case 300: return "Multiple Choices";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 305: return "Use Proxy";
    case 306: return "Unused";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 407: return "Proxy Authentication Required";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 416: return "Range Not Satisfiable";
    case 417: return "Expectation Failed";
    case 421: return "Misdirected Request";
    case 422: return "Unprocessable Content";
    case 426: return "Upgrade Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    default: return sts < 300 ? "OK" : "HTTP error";
    }
}

// RFC 9110 5.6.7 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
const char *HTTPServerSocket::httpdate(time_t t, char (&buf)[30]) {
    static constexpr char days[] = "SunMonTueWedThuFriSat";
    static constexpr char mons[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const chrono::sys_seconds tp{chrono::seconds(t)};
    const auto day = chrono::floor<chrono::days>(tp);
    const chrono::year_month_day ymd(day);
    const chrono::hh_mm_ss hms(tp - day);
    const int year = (int)ymd.year();
    auto two = [&buf](int pos, llong n) {
	buf[pos] = (char)('0' + n / 10);
	buf[pos + 1] = (char)('0' + n % 10);
    };

    memcpy(buf, days + 3 * (size_t)chrono::weekday(day).c_encoding(), 3);
    memcpy(buf + 3, ", ", 2);
    two(5, (long)(uint)ymd.day());
    buf[7] = ' ';
    memcpy(buf + 8, mons + 3 * (size_t)((uint)ymd.month() - 1), 3);
    buf[11] = ' ';
    two(12, year / 100);
    two(14, year % 100);
    buf[16] = ' ';
    two(17, hms.hours().count());
    buf[19] = ':';
    two(20, hms.minutes().count());
    buf[22] = ':';
    two(23, hms.seconds().count());
    memcpy(buf + 25, " GMT", 5);
    return buf;
}

// read exactly len bytes: a single read() is short for large or slow files
bool HTTPServerSocket::readfull(int fd, char *buf, size_t len) {
    while (len) {
	ssize_t n = ::read(fd, buf, (uint)min(len, (size_t)1 << 30));

	if (n > 0) {
	    buf += n;
	    len -= (size_t)n;
	} else if (n == 0 || errno != EINTR) {
	    return false;
	}
    }
    return true;
}

HTTPServerSocket::HTTPServerSocket(Dispatcher &d, const Socket &sock):
    DispatchServerSocket(d, sock) {
    stats.accepted.fetch_add(1, memory_order_relaxed);
    stats.conns.fetch_add(1, memory_order_relaxed);
}

HTTPServerSocket::~HTTPServerSocket(void) {
    stats.conns.fetch_sub(1, memory_order_relaxed);
    free(data);
    fileclose();
    if (postdatasz)
	delete [] postdata;
}

void HTTPServerSocket::fileclose(void) {
    fbuf.reset();
    if (ffd != -1) {
	::close(ffd);
	ffd = -1;
    }
    fleft = 0;
}

#ifdef __linux__
// plain sockets, and TLS with kernel TLS, send files without a user space copy
bool HTTPServerSocket::filedirect(void) const {
    const SocketLayer *l = layer();

    return !l || l->ktls();
}
#endif

// 1: iov refilled, 2: sent by sendfile(), 0: would block, -1: error
int HTTPServerSocket::filenext(void) {
#ifdef __linux__
    if (filedirect()) {
	SocketLayer *l = layer();

	while (fleft) {
	    const size_t cnt = (size_t)min(fleft, 1UL << 30);
	    const ssize_t n = l ? l->sendfile(*this, ffd, &foff, cnt) :
		::sendfile(fd(), ffd, &foff, cnt);

	    if (n > 0)
		fleft -= (ulong)n;
	    else if (n < 0 && (l ? blocked() : errno == EAGAIN))
		return 0;
	    else if (n == 0 || !(l ? interrupted() : errno == EINTR))
		return -1;			// 0: the file shrank
	}
	return 2;
    }
#endif
    const ulong n = min(fleft, MaxRead);

    if (!readfull(ffd, fbuf.get(), n))
	return -1;
    iov[2].iov_base = fbuf.get();
    iov[2].iov_len = (iovlen_t)n;
    fleft -= n;
    return 1;
}

void HTTPServerSocket::postdata_grow(DispatchObjCB cb, ulong keepsize, ulong
    newsize) {
    char *old = postdata;

    postdata = new char[newsize];
    memcpy(postdata, old, keepsize);
    if (postdatasz)
	delete [] old;
    ready(cb);
}

void HTTPServerSocket::readhdrs() {
    uint in;
    uint room = (uint)(sz - datasz);

    // a slow drip must not hold the connection past a total time
    if (error() || (hstart && uticks() - hstart > (usec_t)rto * 4000)) {
	disconnect();
	return;
    }
    if (room <= 1) {
	char *p;

	if (sz > MaxHdrs) {
	    // parse() never ran: reset what reply() reads
	    begin = uticks();
	    cmd = "BADCMD";
	    path = "/";
	    prot = "HTTP/1.0";
	    method = Method::Other;
	    postin = postsz = 0;
	    error(431, true);
	    return;
	}

	sz = min(sz < 1000 ? 1000UL : sz * 2, MaxHdrs + 1);
	room = (uint)(sz - datasz);
	if ((p = (char *)realloc(data, sz)) == nullptr) {
	    disconnect();
	    return;
	}
	data = p;
    }
    // - 1 to leave room for savechar logic
    in = (uint)read(data + datasz, room - 1);
    if (in == (uint)-1) {
	disconnect();
	return;
    }
    if (in && !hstart)
	hstart = uticks();
    if (datasz + in > 3) {
	ulong oldsz = datasz;

	room = datasz < 3 ? (uint)datasz : 3;
	datasz += in;
	// coverity[string_null : FALSE ]
	scan(data + oldsz - room, in + room);
    } else {
	datasz += in;
	readable(readhdrs, rto);
    }
}

void HTTPServerSocket::readpost() {
    ulong in = 0;
    // chunked: size unknown so always use own buffer
    const bool chunky = postsz == (ulong)-1;
    bool eof = false;
    ulong room = postdatasz ? postdatasz - postin : chunky ? 0 : sz - datasz;
    ulong left = chunky ? room : postsz - postin;

    if (msg == DispatchTimeout) {
	disconnect();
	return;
    }
    // grow as data arrives so a declared length alone reserves nothing
    if (msg != DispatchClose && (chunky ? room <= 100 : postdatasz ? !room :
	room < left + 1)) {
	in = min(postin < 8UL * 1024 ? 16UL * 1024 : postin * 2, chunky ?
	    MaxBody : postsz);
	if (chunky && in <= postin + 100) {
	    error(413, true);
	    return;
	}
	postdata_grow(readpost, postin, in + 1);
	postdatasz = in;
	return;
    }
    if (msg == DispatchClose || (in = (ulong)read(postdata + postin,
	(uint)min(left, room))) == (ulong)-1) {
	// a half closed client may have already sent the whole chunked body
	if (!chunky || !postdatasz) {
	    disconnect();
	    return;
	}
	eof = true;
	in = 0;
    }
    if (!postdatasz)
	datasz += in;
    postin += in;
    left -= in;
    // in place: [0, chunkin) is decoded, raw data resumes at chunkin + gap
    ulong gap = 0;

    while (postchunking && chunkin + gap < postin) {
	ulong chunksize = 0;
	ulong pos = chunkin + gap;

	// skip over terminating CRLF of previous chunk
	if (chunkin && !chunktrailers) {
	    if (postin < pos + 2)
		break;
	    if (postdata[pos] != '\r' || postdata[pos + 1] != '\n') {
		error(400, true);
		return;
	    }
	    pos += 2;
	}
	if (postin <= pos)
	    break;

	const ulong avail = postin - pos;
	const char *lf = (const char *)memchr(postdata + pos, '\n',
	    min(avail, MaxChunkLine + 1));

	if (!lf) {
	    if (avail > MaxChunkLine) {
		error(400, true);
		return;
	    }
	    break;
	}
	// a bare LF would be a line end to a lenient peer
	if (lf == postdata + pos || lf[-1] != '\r') {
	    error(400, true);
	    return;
	}
	if (chunktrailers) {
	    if (lf == postdata + pos + 1) {
		// final CRLF
		postsz = chunkin;
		left = 0;
	    } else if (++chunktrailers > MaxHdrCount) {
		error(431, true);
		return;
	    }
	} else {
	    const string_view line(postdata + pos, (size_t)(lf - 1 -
		(postdata + pos)));
	    const size_t ext = min(line.find_first_of("; \t"), line.size());

	    if (!parsenum(line.substr(0, ext), chunksize, 16) ||
		line.substr(ext).contains('\r')) {
		error(400, true);
		return;
	    }
	    if (chunksize > MaxBody - chunkin) {
		error(413, true);
		return;
	    }
	}
	++lf;
	gap = (ulong)(lf - postdata) - chunkin;
	if (postsz != (ulong)-1)
	    break;
	if (!chunksize) {
	    if (!chunktrailers)
		chunktrailers = 1;
	    continue;
	}
	memmove(postdata + chunkin, lf, min((size_t)(postdata + postin - lf),
	    (size_t)chunksize));
	chunkin += chunksize;
    }
    if (gap) {
	if (chunkin + gap < postin)
	    memmove(postdata + chunkin, postdata + chunkin + gap,
		(size_t)(postin - chunkin - gap));
	postin -= gap;
    }
    if (left || postsz == (ulong)-1) {
	if (eof)
	    disconnect();
	else
	    readable(readpost, rto);
    } else {
	savechar = postdata[postsz];
	postdata[postsz] = '\0';
	begin = uticks();		// exclude the upload from the timing
	exec();
    }
}

void HTTPServerSocket::scan(char *buf, ulong len, bool append) {
    size_t pos = string_view(buf, len).find("\r\n\r\n");

    if (pos == string_view::npos) {
	readable(readhdrs, rto);
	return;
    }
    buf += pos;
    postdata = buf + 4;
    buf[1] = '\0';
    if (append)
	ready(parse);
    else
	parse();
}

#pragma warning(disable: 26430)
void HTTPServerSocket::parse(void) {
    // RFC 9110 9.1: methods are case-sensitive
    static constexpr pair<const char *, Method> methods[] = {
	{"GET", Method::Get}, {"HEAD", Method::Head}, {"POST", Method::Post},
	{"PUT", Method::Put}, {"DELETE", Method::Delete}
    };
    char *p, *pp, *end;
    char *buf = data;
    const char *val;
    bool noprot;

    begin = uticks();
    path = "/";
    prot = "HTTP/1.0";
    method = Method::Other;
    connclose = connkeepalive = false;
    postin = postsz = 0;
    // scan() ended the header block with a NUL, so any earlier one is injected
    if (strlen(data) != (size_t)(postdata - 3 - data)) {
	cmd = "BADCMD";
	error(400, true);
	return;
    }
    // RFC 9112 2.2: ignore empty lines before the request line
    buf += strspn(buf, " \t\r\n");
    cmd = buf;
    p = buf + strcspn(buf, " \t\r");
    // a bare LF would be a line end to a lenient peer
    if (p == buf || (*p != ' ' && *p != '\t') ||
	buf[strcspn(buf, "\r\n")] == '\n') {
	cmd = "BADCMD";
	error(400, true);
	return;
    }
    *p++ = '\0';
    for (const auto &[name, m] : methods) {
	if (!strcmp(cmd, name)) {
	    method = m;
	    break;
	}
    }
    p += strspn(p, " \t");
    path = pp = p;
    p += strcspn(p, " \t\r");
    noprot = (*p == '\r');
    *p++ = '\0';
    // RFC 9112 3.2.2: absolute-form target so drop the scheme and authority
    if (*pp != '/' && (!strnicmp(pp, "http://", 7) ||
	!strnicmp(pp, "https://", 8))) {
	char *s = strchr(pp, ':') + 3;

	s += strcspn(s, "/?");
	if (*s != '/')
	    *--s = '/';
	path = pp = s;
    }
    postargs.clear();
    if ((pp = strchr(pp, '?')) == nullptr) {
	argdata.clear();
	args.clear();
    } else {
	*pp++ = '\0';
	argdata = pp;
	if (!urldecode(pp, args)) {
	    error(414, true);
	    return;
	}
    }
    if (!noprot) {
	p += strspn(p, " \t");
	prot = p;
	p += strcspn(p, " \t\r");
	// trailing blanks must not hide the headers
	while (*p == ' ' || *p == '\t')
	    *p++ = '\0';
	if (*p != '\r') {
	    prot = "HTTP/1.0";
	    error(400, true);
	    return;
	}
	*p++ = '\0';
    }
    // scan() turned only the last header LF into NUL: CR is otherwise bare
    if (*p == '\n') {
	p++;
    } else if (*p) {
	error(400, true);
	return;
    }
    // RFC 9112 2.3: HTTP-name is case-sensitive
    if (strncmp(prot, "HTTP/", 5) != 0 || (uchar)(prot[5] - '0') > 9 ||
	prot[6] != '.' || (uchar)(prot[7] - '0') > 9 || prot[8]) {
	prot = "HTTP/1.0";
	error(400, true);
	return;
    } else if (prot[5] != '1') {
	prot = "HTTP/1.1";
	error(505, true);
	return;
    } else if (prot[7] > '1') {
	prot = "HTTP/1.1";
    }
    buf = p;
    attrs.clear();
    while (*buf) {
	end = buf + strcspn(buf, "\r\n");
	const bool crlf = *end == '\r' && end[1] == '\n';

	// scan() replaces the final CR's LF with NUL; reject other bare CR/LF.
	if (*end && !crlf && (*end != '\r' || end[1])) {
	    error(400, true);
	    return;
	}
	// obsolete line folding is a request smuggling vector
	if (crlf && (end[2] == ' ' || end[2] == '\t')) {
	    error(400, true);
	    return;
	}
	p = end;
	while (p > buf && (p[-1] == ' ' || p[-1] == '\t'))
	    p--;
	*p = '\0';
	if (p == buf) {
	    // a blank line ends the headers but a blank-looking one is bogus
	    if (end != buf) {
		error(400, true);
		return;
	    }
	    break;
	}
	// RFC 9112 5.1: reject whitespace in or around a field name
	if ((p = strchr(buf, ':')) == nullptr || p == buf ||
	    strcspn(buf, " \t") < (size_t)(p - buf)) {
	    error(400, true);
	    return;
	}
	*p++ = '\0';
	p += strspn(p, " \t");
	if (attrs.size() >= MaxHdrCount) {
	    error(431, true);
	    return;
	}
	if (stringieq(buf, "connection")) {
	    connclose |= hastoken(p, "close");
	    connkeepalive |= hastoken(p, "keep-alive");
	}

	auto [it, added] = attrs.try_emplace(buf, p);

	if (!added) {
	    if (stringieq(buf, "content-length") ||
		stringieq(buf, "host") ||
		stringieq(buf, "transfer-encoding")) {
		error(400, true);
		return;
	    }
	    it->second = p;
	}
	if (!crlf)
	    break;
	buf = end + 2;
    }
    // RFC 9112 3.2: HTTP/1.1 requires a Host
    if (prot[7] == '1' && !attr("host")) {
	error(400, true);
	return;
    }
    val = attr("transfer-encoding");
    postchunking = false;
    if (val) {
	if (attr("content-length")) {
	    error(400, true);
	    return;
	}
	// bare chunked only
	if (!stringieq(val, "chunked")) {
	    error(501, true);
	    return;
	}
	postchunking = true;
	chunktrailers = 0;
	chunkin = 0;
	postsz = (ulong)-1;
    } else if ((val = attr("content-length")) != nullptr) {
	if (!parsenum(val, postsz)) {
	    error(400, true);
	    return;
	}
	if (postsz > MaxBody) {
	    error(413, true);
	    return;
	}
    }
    postin = min(datasz - (ulong)(postdata - data), postsz);
    if (postin < postsz) {
	if (prot[7] == '1' && (val = attr("expect")) != nullptr &&
	    stringieq(val, "100-continue")) {
	    static constexpr char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";

	    // best effort: the client sends the body after a timeout anyway
	    (void)write(cont, (uint)sizeof (cont) - 1);
	}
	postpre(readpost);
    } else {
	savechar = postdata[postsz];
	postdata[postsz] = '\0';
	exec();
    }
}

void HTTPServerSocket::exec(void) {
    const char *val;

    if (paused.load(memory_order_relaxed)) {
	error(503);
	return;
    }
    using enum Method;

    switch (method) {
    case Get:
	get(false);
	break;
    case Head:
	get(true);
	break;
    case Post:
	// ignore parameters such as "; charset=..."
	if ((val = attr("content-type")) != nullptr && stringieq(string_view(
	    val, strcspn(val, " \t;")), "application/x-www-form-urlencoded") &&
	    !urldecode(postdata, postargs)) {
	    error(413, true);
	    break;
	}
	post();
	break;
    case Put:
	put();
	break;
    case Delete:
	del();
	break;
    default:
	error(501);
    }
}

// split before unescaping so an encoded '&' or '=' stays in its field
template<class F>
bool HTTPServerSocket::splitargs(char *buf, const F &f) {
    while (buf) {
	char *rest = strchr(buf, '&');

	if (rest)
	    *rest++ = '\0';
	buf += strspn(buf, " \t");
	if (*buf) {
	    char *eq = strchr(buf, '=');

	    if (eq) {
		*eq++ = '\0';
		URL::unescape(eq);
	    }
	    URL::unescape(buf);
	    if (!f(buf, eq))
		return false;
	}
	buf = rest;
    }
    return true;
}

bool HTTPServerSocket::urldecode(char *buf, attrmap &amap) {
    amap.clear();
    return splitargs(buf, [&amap](const char *key, const char *val) {
	amap[key] = val ? val : "";
	return amap.size() <= MaxArgs;
    });
}

void HTTPServerSocket::send(void) {
    ssize_t out;

    if (error()) {
	disconnect();
	return;
    }
    if (ka && nagleon) {
	nodelay(true);
	nagleon = false;
    }
    for (;;) {
	const int cnt = iov[2].iov_len ? 3 : iov[1].iov_len ? 2 : 1;
	size_t left;
	bool more = false;

	if ((out = writev(iov, cnt)) == -1)
	    break;
	left = (size_t)out;
	for (auto &v : iov) {
	    const size_t n = min<size_t>(left, v.iov_len);

	    v.iov_len -= (iovlen_t)n;
	    if (n)
		v.iov_base = (char *)v.iov_base + n;
	    left -= n;
	    more |= v.iov_len != 0;
	}
	if (more) {
	    writeable(send, wto);
	    return;
	}
	if (!fleft)
	    break;
	if ((out = filenext()) == 0) {
	    writeable(send, wto);
	    return;
	}
	if (out != 1)
	    break;
    }
    fileclose();
    if (ka && out != -1) {
	// own body buffer may hold pipelined bytes read past a chunked body
	datasz = postdatasz ? postin - postsz : datasz - postsz -
	    (ulong)(postdata - data);
	replydone(senddone);
    } else {
	disconnect();
    }
}

void HTTPServerSocket::senddone() {
    _status = 0;
    hstart = datasz ? uticks() : 0;
    postdata[postsz] = savechar;
    if (postdatasz) {
	// move pipelined bytes from the body buffer to the header buffer
	if (datasz >= sz) {
	    free(data);
	    sz = datasz + 1000;
	    if ((data = (char *)malloc(sz)) == nullptr) {
		disconnect();
		return;
	    }
	}
	memcpy(data, postdata + postsz, datasz);
	postdata_free();
	postdatasz = 0;
    } else if (datasz) {
	memmove(data, postdata + postsz, datasz);
    }
    if (datasz)
	scan(data, datasz, true);
    else
	readable(readhdrs, rto);
}

// REST resource: the first segment after any api/ and vN/
string_view HTTPServerSocket::resource(string_view p) {
    size_t end;

    if (p.starts_with('/'))
	p.remove_prefix(1);
    if (p.starts_with("api/"))
	p.remove_prefix(4);
    end = p.find('/');
    if (end != p.npos && end > 1 && p[0] == 'v' && isdigit((uchar)p[1])) {
	p.remove_prefix(end + 1);
	end = p.find('/');
    }
    return p.substr(0, end);
}

void HTTPServerSocket::reply(const char *p, ulong len) {
    char key[64];
    char *k = key + 6;
    char *const last = key + sizeof (key) - 1;
    // RFC 9110 6.4.1: these have no body and 204/304 no length either
    const bool nolen = _status == 204 || _status == 304;
    const bool nobody = nolen || method == Method::Head;
    const string_view body(ss.view());
    const usec_t elapsed = uticks() - begin;

    if (!nolen)
	hdrs.writev("Content-Length: ", (ullong)body.size() + len, CRLF);
    hdrs.write(CRLF);
    const bool compact = !fleft && len <= 256 && body.size() <= 256 - len;

    if (compact && !nobody) {
	if (!body.empty())
	    hdrs.write(body);
	if (len)
	    hdrs.write(p, (streamsize)len);
    }
    const string_view headers(hdrs.view());

    iov[0].iov_base = (char *)headers.data();	// NOSONAR
    iov[0].iov_len = (iovlen_t)headers.size();
    iov[1].iov_base = (char *)body.data();	// NOSONAR
    iov[1].iov_len = nobody || compact ? 0 : (iovlen_t)body.size();
    iov[2].iov_base = (char *)p;		// NOSONAR
    iov[2].iov_len = nobody || compact ? 0 : (iovlen_t)(len - fleft);
    // an early error may leave the body unread
    stats.requests.record(_status, elapsed, min(postin, postsz),
	nobody ? 0 : (ullong)body.size() + len);
    memcpy(key, "http::", 6);
    // Timing keeps every key forever: only 2xx API replies use a path prefix
    if (_status >= 200 && _status < 300) {
	const string_view res(staticfile ? "file" : resource(path));
	auto put = [&k, last](char c) {
	    if (k < last)
		*k++ = (uchar)c > ' ' && (uchar)c < 0x7f ? c : '_';
	};

	for (const char *s = cmd; *s; s++)
	    put((char)tolower((uchar)*s));
	put(':');
	put(':');
	for (char c : res)
	    put(c);
    } else {
	k = to_chars(k, last, _status).ptr;
    }
    *k = '\0';
    staticfile = false;
#ifdef UNICODE
    dtiming.add(achartowstring(string_view(key, (size_t)(k - key))).c_str(),
	elapsed);
#else
    dtiming.add(key, (uint)(k - key), elapsed);
#endif
    if (_status < 400)
	dlogl(Log::Info, Log::cmd(cmd), Log::kv(T("path"), path),
	    Log::kv(T("sts"), _status), Log::kv(T("duration"), elapsed / 1000));
    else
	dlogl(Log::Note, Log::cmd(cmd), Log::kv(T("path"), path),
	    Log::kv(T("sts"), _status));
    send();
}

void HTTPServerSocket::reply(int fd, ulong len) {
    const ulong n = min(len, MaxRead);

#ifdef __linux__
    if (len > MaxRead && filedirect()) {	// sendfile() in send()
	ffd = fd;
	fleft = len;
	foff = 0;
	reply(nullptr, len);
	return;
    }
#endif
    fbuf = make_unique_for_overwrite<char[]>(n);
    if (!readfull(fd, fbuf.get(), n)) {
	::close(fd);
	error(500);
	return;
    }
    if (len > n) {
	ffd = fd;
	fleft = len - n;
    } else {
	::close(fd);
    }
    reply(fbuf.get(), len);
}

void HTTPServerSocket::sendmetrics(bool close) {
    const char *val = arg("timing");
    string q(argdata);
    size_t top = 50;
    PrometheusWriter w(attr("accept"));

    w.labels(dspr.config());
    if (val)
	(void)from_chars(val, val + strlen(val), top);
    // name[] may repeat so scan the raw query
    (void)splitargs(q.data(), [&w](const char *key, const char *v) {
	if (v && !strcmp(key, "name[]"))
	    w.filter(v);
	return true;
    });
    metrics(w);
    if (top)
	w.timing(dtiming, top);
    status(200, w.contenttype(), 0, {}, close);
    *this << w.finish();
    reply();
}

void HTTPServerSocket::status(uint sts, string_view mime, time_t mtime,
    string_view str, bool close) {
    char dt[30];
    const bool http11 = prot[7] == '1';
    const char *pragma;

    if (str.empty())
	str = statusmsg(sts);
    hdrs.reset();
    ss.reset();
    hdrs.writev(prot, ' ', sts, ' ', str, CRLF);
    if (date) {
	static thread_local char now[30] = "";
	static thread_local time_t last;

	if (const time_t t = time(nullptr); t != last) {
	    last = t;
	    httpdate(t, now);
	}
	header("Date", now);
    }
    if (!mime.empty())
	header("Content-Type", mime);
    if (mtime)
	header("Last-Modified", httpdate(mtime, dt));
    _status = sts;
    // an unread body would be parsed as the next request
    if (close || postin < postsz) {
	hdrs.write("Connection: close\r\n");
	ka = false;
	return;
    }
    ka = !connclose && (http11 || connkeepalive || ((pragma = attr("pragma")) &&
	stringieq(pragma, "keep-alive")));
    // only a change from the protocol default needs a header
    if (ka != http11)
	hdrs.write(ka ? "Connection: keep-alive\r\n" : "Connection: close\r\n");
}

void HTTPServerSocket::header(string_view attr, string_view val) {
    hdrs.writev(attr, ": ", val, CRLF);
}

void HTTPServerSocket::error(uint sts, bool close) {
    error(sts, statusmsg(sts).data(), close);
}

void HTTPServerSocket::error(uint sts, const char *errstr, bool close) {
    const string_view why(errstr);

    status(sts, "text/plain", 0, why, close);
    ss.writev(sts, ' ', why, CRLF);
    reply();
}

void HTTPServerSocket::done() {
    erase();
}

void HTTPServerSocket::metrics(PrometheusWriter &w) const {
    w.counter({"http_server_accepted_connections",
	"Accepted HTTP connections"}, stats.accepted.load(
	memory_order_relaxed));
    w.gauge({"http_server_open_connections", "Open HTTP connections"},
	(double)stats.conns.load(memory_order_relaxed));
    stats.requests.report(w, "http_server");
    w.process();
    cntrstats.report(w);
    gaugestats.report(w);
    gdstats.report(w);
    sumstats.report(w);
    tdstats.report(w);
}

void HTTPServerSocket::get(bool head) {
    const char *ext, *val;
    int fd;
    string s;
    time_t since;
    struct stat statbuf;
    uint sts = 200;

    if (!strcmp(path, "/metrics")) {
	sendmetrics();
	return;
    }
    const Config &cfg = dspr.config();

    s = tstringtoastring(cfg.get(T("docroot"), nullptr, section()));
    if (s.empty()) {
	s = tstringtoastring(cfg.get(T("installdir")));
	s += s.empty() ? "htdocs" : "/htdocs";
    }
    staticfile = true;
    if (*path != '/')
	s += '/';
    if (path[0] == '/' && !path[1]) {
	s += "/default.html";		    // deal w/ language later
    } else {
	const size_t n = s.size();

	s += path;
	s.resize(n + URL::unescape(s.data() + n, false));
#ifdef _WIN32
	if (string_view(s).substr(n).contains('\\')) {
	    error(403);
	    return;
	}
#endif
    }
    for (const char *pp = s.c_str(); (pp = strstr(pp, "/..")) != nullptr;
	pp += 3) {
	if (pp[3] == '/' || pp[3] == '\0') {
	    error(403);
	    return;
	}
    }
    // s always contains a '/' so only dots in the file name are extensions
    size_t dot = s.rfind('.');

    ext = dot != s.npos && dot > s.rfind('/') ? s.c_str() + dot + 1 : nullptr;
    if ((fd = ::open(s.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK |
	O_SEQUENTIAL)) == -1) {
	error(404);
	return;
    }
    if (fstat(fd, &statbuf)) {
	::close(fd);
	error(404);
	return;
    }
    if ((statbuf.st_mode & S_IFMT) != S_IFREG) {
	::close(fd);
	error(403);
	return;
    }
    // RFC 9110 13.2.2: If-Unmodified-Since precedes If-Modified-Since
    if ((val = attr("if-unmodified-since")) != nullptr &&
	(since = parse_date(achartotchar(val))) != 0 &&
	since < statbuf.st_mtime)
	sts = 412;
    else if ((val = attr("if-modified-since")) != nullptr &&
	parse_date(achartotchar(val)) >= statbuf.st_mtime)
	sts = 304;
#ifdef _WIN32
    if (sts == 200 && statbuf.st_size >= (ulong)-1) {
	::close(fd);
	error(500);
	return;
    }
#endif
    status(sts, mimetype(ext), statbuf.st_mtime);
    if (sts == 200 && !head) {
	reply(fd, (ulong)statbuf.st_size);
	return;
    }
    ::close(fd);
    reply(nullptr, sts == 200 ? (ulong)statbuf.st_size : 0);
}

string_view HTTPServerSocket::mimetype(const char *ext) const {
    struct mimeent {
	attrkey ext;
	string_view type;
    };
    // literal keys hash at compile time; sorted by hash for lookup
    static constexpr auto mime = [] {
	auto a = to_array<mimeent>({
	    { "7z", "application/x-7z-compressed" },
	    { "aac", "audio/aac" },
	    { "avi", "video/x-msvideo" },
	    { "avif", "image/avif" },
	    { "bmp", "image/bmp" },
	    { "bz2", "application/x-bzip2" },
	    { "css", "text/css" },
	    { "csv", "text/csv" },
	    { "deb", "application/vnd.debian.binary-package" },
	    { "doc", "application/msword" },
	    { "docx", "application/vnd.openxmlformats-officedocument."
		"wordprocessingml.document" },
	    { "eot", "application/vnd.ms-fontobject" },
	    { "epub", "application/epub+zip" },
	    { "flac", "audio/flac" },
	    { "gif", "image/gif" },
	    { "gz", "application/gzip" },
	    { "heic", "image/heic" },
	    { "htm", "text/html" },
	    { "html", "text/html" },
	    { "ico", "image/vnd.microsoft.icon" },
	    { "ics", "text/calendar" },
	    { "jar", "application/java-archive" },
	    { "jpeg", "image/jpeg" },
	    { "jpg", "image/jpeg" },
	    { "js", "text/javascript" },
	    { "json", "application/json" },
	    { "m4a", "audio/mp4" },
	    { "md", "text/markdown" },
	    { "mjs", "text/javascript" },
	    { "mkv", "video/x-matroska" },
	    { "mov", "video/quicktime" },
	    { "mp3", "audio/mpeg" },
	    { "mp4", "video/mp4" },
	    { "mpeg", "video/mpeg" },
	    { "mpg", "video/mpeg" },
	    { "odp", "application/vnd.oasis.opendocument.presentation" },
	    { "ods", "application/vnd.oasis.opendocument.spreadsheet" },
	    { "odt", "application/vnd.oasis.opendocument.text" },
	    { "oga", "audio/ogg" },
	    { "ogg", "audio/ogg" },
	    { "ogv", "video/ogg" },
	    { "otf", "font/otf" },
	    { "pdf", "application/pdf" },
	    { "png", "image/png" },
	    { "ppt", "application/vnd.ms-powerpoint" },
	    { "pptx", "application/vnd.openxmlformats-officedocument."
		"presentationml.presentation" },
	    { "rar", "application/vnd.rar" },
	    { "rpm", "application/x-rpm" },
	    { "rtf", "application/rtf" },
	    { "sh", "application/x-sh" },
	    { "svg", "image/svg+xml" },
	    { "tar", "application/x-tar" },
	    { "tgz", "application/gzip" },
	    { "text", "text/plain" },
	    { "tif", "image/tiff" },
	    { "tiff", "image/tiff" },
	    { "ttf", "font/ttf" },
	    { "txt", "text/plain" },
	    { "vcf", "text/x-vcard" },
	    { "vsd", "application/vnd.visio" },
	    { "wasm", "application/wasm" },
	    { "wav", "audio/x-wav" },
	    { "weba", "audio/webm" },
	    { "webm", "video/webm" },
	    { "webp", "image/webp" },
	    { "woff", "font/woff" },
	    { "woff2", "font/woff2" },
	    { "xbm", "image/x-bitmap" },
	    { "xhtml", "application/xhtml+xml" },
	    { "xls", "application/vnd.ms-excel" },
	    { "xlsx", "application/vnd.openxmlformats-officedocument."
		"spreadsheetml.sheet" },
	    { "xml", "application/xml" },
	    { "xz", "application/x-xz" },
	    { "yaml", "application/yaml" },
	    { "yml", "application/yaml" },
	    { "zip", "application/x-zip-compressed" },
	    { "zst", "application/zstd" }
	});

	ranges::sort(a, {}, [](const mimeent &e) { return e.ext.hash; });
	return a;
    }();
    static constexpr auto hash = [](const mimeent &e) { return e.ext.hash; };

    static_assert(ranges::adjacent_find(mime, {}, hash) == mime.end(),
	"duplicate mimetype hash");
    if (ext) {
	const strhash_t h = stringihash(string_view(ext));
	// a class, not a pointer, on MSVC
	// NOLINTNEXTLINE(llvm-qualified-auto,readability-qualified-auto)
	auto it = ranges::lower_bound(mime, h, {}, hash);

	if (it != mime.end() && it->ext.hash == h)
	    return it->type;
    }
    return "application/octet-stream";
}
