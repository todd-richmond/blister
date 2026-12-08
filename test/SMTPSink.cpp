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

// SMTP and LMTP server that accepts and discards mail for client load tests

#include "stdapi.h"
#include <array>
#include <format>
#include <fstream>
#include <source_location>
#include <signal.h>
#include "Config.h"
#include "Dispatch.h"
#include "Log.h"
#include "TLSSocket.h"

static TLSContext tlsctx;

static constexpr uint BUFSZ = 256 * 1024;
static constexpr ulong TIMEOUT = 60000;

static atomic<ulong> bytes, msgs;
static bool chunking = true, verify = false;
static atomic_bool qflag;
static ushort tlsport;			// unit test implicit TLS listener

// the first 4 bytes of a command verb in lower case
static constexpr uint32_t verb(const char (&s)[5]) {
    return bit_cast<uint32_t>(array<char, 4>{ s[0], s[1], s[2], s[3] });
}

// next '.' at or after p that starts a line, p[-1] must be readable
static const char *dotscan(const char *p, const char *end) {
#ifdef __AVX2__
    const auto hits = [](const char *s) {
	return _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256(
	    (const __m256i *)s), _mm256_set1_epi8('.')), _mm256_cmpeq_epi8(
	    _mm256_loadu_si256((const __m256i *)(s - 1)),
	    _mm256_set1_epi8('\n')));
    };

    for (; end - p >= 128; p += 128) {
	__m256i h = _mm256_or_si256(_mm256_or_si256(hits(p), hits(p + 32)),
	    _mm256_or_si256(hits(p + 64), hits(p + 96)));

	if (!_mm256_testz_si256(h, h))
	    break;
    }
    for (; end - p >= 32; p += 32) {
	uint m = (uint)_mm256_movemask_epi8(hits(p));

	if (m)
	    return p + countr_zero(m);
    }
#elif defined(__aarch64__)
    const auto hits = [](const char *s) {
	return vandq_u8(vceqq_u8(vld1q_u8((const uint8_t *)s), vdupq_n_u8('.')),
	    vceqq_u8(vld1q_u8((const uint8_t *)(s - 1)), vdupq_n_u8('\n')));
    };

    for (; end - p >= 64; p += 64) {
	if (vmaxvq_u8(vorrq_u8(vorrq_u8(hits(p), hits(p + 16)),
	    vorrq_u8(hits(p + 32), hits(p + 48)))))
	    break;
    }
    for (; end - p >= 16; p += 16) {
	// 4 bits per byte, first byte in the low bits
	uint64_t m = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(
	    vreinterpretq_u16_u8(hits(p)), 4)), 0);

	if (m)
	    return p + countr_zero(m) / 4;
    }
#endif
    while ((p = (const char *)memchr(p, '.', (size_t)(end - p))) != nullptr) {
	if (p[-1] == '\n')
	    return p;
	++p;
    }
    return end;
}

class SMTPSinkSocket: public DispatchServerSocket {
public:
    SMTPSinkSocket(Dispatcher &d, const Socket &sock):
	DispatchServerSocket(d, sock),
	buf(make_unique_for_overwrite<char[]>(BUFSZ)) {}

    void start(void) override {
	Sockaddr sa;

	nodelay(true);
	out = "220 sink ESMTP\r\n";
	if (!tlsport || !sockname(sa) || sa.port() != tlsport)
	    flush();
	else if (tlsctx.layer(*this))
	    shake();
	else
	    erase();
    }
    static const tchar *section(void) { return T("smtpsink"); }

private:
    enum class State { Cmd, Data, Bdat };

    uint auth = 0, chunks = 0, rcpts = 0;	// auth: SASL replies expected
    string body, out;
    unique_ptr<char[]> buf;
    uint have = 0, pos = 0, scan = 0;
    bool last = false, lmtp = false, quit = false, starting = false;
    size_t left = 0, sent = 0, size = 0;
    State state = State::Cmd;

    void chunk(void);
    void command(const char *p, uint len);
    void delivered(void);
    void flush(void);
    void parse(void);
    void reset(void) {
	chunks = rcpts = 0;
	size = 0;
	body.clear();
    }

    DSP_DECLARE(SMTPSinkSocket, input);
    DSP_DECLARE(SMTPSinkSocket, output);
    DSP_DECLARE(SMTPSinkSocket, shake);
};

void SMTPSinkSocket::command(const char *p, uint len) {
    string_view line(p, len);
    uint vlen = (uint)min(line.find(' '), line.size());
    uint32_t w = 0;

    if (auth) {
	if (line == "*") {
	    auth = 0;
	    out += "501 5.7.0 Authentication cancelled\r\n";
	} else {
	    out += --auth ? "334 UGFzc3dvcmQ6\r\n" :
		"235 2.7.0 Authentication successful\r\n";
	}
	return;
    }
    if (vlen >= 4) {
	memcpy(&w, p, 4);
	w |= 0x20202020U;
    }
    // only STARTTLS and XCLIENT are not 4 characters
    if (w == verb("star") ? vlen != 8 || cstrnicmp(p + 4, "TTLS", 4) :
	w == verb("xcli") ? vlen != 7 || cstrnicmp(p + 4, "ENT", 3) :
	vlen != 4)
	w = 0;
    switch (w) {
    case verb("rcpt"):
	if (line.contains("bad")) {
	    out += "550 5.1.1 No such user\r\n";
	} else {
	    out += "250 2.1.5 Ok\r\n";
	    ++rcpts;
	}
	break;
    case verb("mail"):
    case verb("rset"):
	reset();
	out += "250 2.1.0 Ok\r\n";
	break;
    case verb("bdat"): {
	// BDAT size [LAST]
	const char *n = p + 4;

	while (n < p + len && *n == ' ')
	    ++n;
	left = 0;
	from_chars(n, p + len, left);
	last = line.size() >= 5 && !cstrnicmp(p + len - 5, " LAST", 5);
	if (left)
	    state = State::Bdat;
	else
	    chunk();
	break;
    }
    case verb("data"):
	if (rcpts) {
	    out += "354 End data with <CR><LF>.<CR><LF>\r\n";
	    state = State::Data;
	} else {
	    out += "554 5.5.1 No valid recipients\r\n";
	}
	break;
    case verb("ehlo"):
    case verb("lhlo"):
	lmtp = w == verb("lhlo");
	reset();
	out += "250-sink\r\n250-PIPELINING\r\n250-SIZE\r\n250-8BITMIME\r\n"
	    "250-ENHANCEDSTATUSCODES\r\n250-DSN\r\n250-AUTH PLAIN LOGIN\r\n"
	    "250-XCLIENT NAME ADDR PROTO HELO\r\n250-ETRN\r\n";
	if (tlsctx.enabled() && !layer())
	    out += "250-STARTTLS\r\n";
	if (chunking)
	    out += "250-CHUNKING\r\n250-BINARYMIME\r\n";
	out += "250 SMTPUTF8\r\n";
	break;
    case verb("helo"):
	lmtp = false;
	reset();
	out += "250 sink\r\n";
	break;
    case verb("auth"): {
	// AUTH mechanism [initial-response]
	string_view mech = line.substr(min(vlen + 1, len));
	bool initial = mech.contains(' ');

	mech = mech.substr(0, mech.find(' '));
	if (stringieq(mech, string_view("PLAIN"))) {
	    auth = initial ? 0 : 1;
	} else if (stringieq(mech, string_view("LOGIN"))) {
	    auth = initial ? 1 : 2;
	} else {
	    out += "504 5.5.4 Unrecognized authentication type\r\n";
	    break;
	}
	out += auth == 2 ? "334 VXNlcm5hbWU6\r\n" : auth ?
	    (initial ? "334 UGFzc3dvcmQ6\r\n" : "334 \r\n") :
	    "235 2.7.0 Authentication successful\r\n";
	break;
    }
    case verb("etrn"):
	out += "250 2.0.0 Queuing started\r\n";
	break;
    case verb("expn"):
	out += "502 5.5.1 EXPN not supported\r\n";
	break;
    case verb("help"):
	out += "214 2.0.0 sink\r\n";
	break;
    case verb("noop"):
    case verb("xcli"):
	out += "250 2.0.0 Ok\r\n";
	break;
    case verb("quit"):
	out += "221 2.0.0 Bye\r\n";
	quit = true;
	break;
    case verb("star"):
	if (tlsctx.enabled() && !layer()) {
	    out += "220 2.0.0 Ready to start TLS\r\n";
	    reset();
	    starting = true;
	    break;
	}
	out += "454 4.7.0 TLS not available\r\n";
	break;
    case verb("vrfy"):
	out += line.contains("bad") ? "550 5.1.1 No such user\r\n" :
	    "252 2.1.5 Cannot VRFY user\r\n";
	break;
    default:
	out += "500 5.5.2 Command unrecognized\r\n";
	break;
    }
}

void SMTPSinkSocket::chunk(void) {
    ++chunks;
    if (last)
	delivered();
    else
	out += "250 2.0.0 Chunk ok\r\n";
}

// reply to the end of a message, once per accepted recipient for LMTP
void SMTPSinkSocket::delivered(void) {
    char reply[128], *end;

    if (!rcpts) {
	out += "554 5.5.1 No valid recipients\r\n";
	reset();
	return;
    }
    end = format_to_n(reply, sizeof (reply) - 2, "250 2.0.0 Ok via={}",
	chunks ? "BDAT" : "DATA").out;
    if (chunks)
	end = format_to(end, "{}", chunks);
    if (verify) {
	if (!chunks && !body.empty()) {
	    // remove the dot that starts each stuffed line
	    char *b = body.data(), *o = b;
	    const char *e = b + body.size();
	    const char *p = *b == '.' ? b + 1 : b;
	    const char *d = dotscan(b + 1, e);

	    for (;;) {
		memmove(o, p, (size_t)(d - p));
		o += d - p;
		if (d == e)
		    break;
		p = d + 1;
		d = dotscan(p, e);
	    }
	    body.resize((size_t)(o - b));
	}
	end = format_to_n(end, reply + sizeof (reply) - 2 - end,
	    " len={} hash={:016x}", body.size(), rapid_hash(body.data(),
	    body.size())).out;
    }
    *end++ = '\r';
    *end++ = '\n';
    for (uint u = 0; u < (lmtp ? rcpts : 1); ++u)
	out.append(reply, (size_t)(end - reply));
    msgs.fetch_add(1, memory_order_relaxed);
    bytes.fetch_add((ulong)size, memory_order_relaxed);
    reset();
}

void SMTPSinkSocket::parse(void) {
    char *b = buf.get();
    uint keep;

    while (pos < have && !quit && !starting) {
	if (state == State::Bdat) {
	    size_t n = min(left, (size_t)(have - pos));

	    if (verify)
		body.append(b + pos, n);
	    size += n;
	    pos += (uint)n;
	    if ((left -= n) != 0)
		break;
	    state = State::Cmd;
	    chunk();
	} else if (state == State::Data) {
	    // a line with only a dot ends the message
	    const char *d = b + max(scan, pos);
	    const char *end = b + have;
	    uint dot;

	    while ((d = dotscan(d, end)) + 2 < end && (d[1] != '\r' ||
		d[2] != '\n'))
		++d;
	    if (d + 2 >= end) {
		scan = (uint)(min(d, end) - b);
		break;
	    }
	    dot = (uint)(d - b);
	    if (verify)
		body.append(b + pos, (size_t)(dot - pos));
	    size += (size_t)(dot - pos);
	    pos = dot + 3;
	    scan = 0;
	    state = State::Cmd;
	    delivered();
	} else {
	    const char *p = b + pos;
	    const char *nl = (const char *)memchr(p, '\n', (size_t)(have -
		pos));
	    uint len;

	    if (!nl) {
		if (pos == 0 && have == BUFSZ) {
		    out += "500 5.5.2 Line too long\r\n";
		    quit = true;
		}
		break;
	    }
	    pos = (uint)(nl - b) + 1;
	    len = (uint)(nl - p);
	    if (len && nl[-1] == '\r')
		--len;
	    command(p, len);
	    // the dot scan needs the LF before the message
	    if (state == State::Data)
		scan = pos;
	}
    }

    // keep unprocessed input and the byte before the next scan position
    keep = state == State::Data ? scan - 1 : pos;
    if (state == State::Data && keep > pos) {
	if (verify)
	    body.append(b + pos, (size_t)(keep - pos));
	size += (size_t)(keep - pos);
	pos = keep;
    }
    keep = min(keep, pos);
    memmove(b, b + keep, (size_t)(have - keep));
    have -= keep;
    pos -= keep;
    if (state == State::Data)
	scan -= keep;
}

void SMTPSinkSocket::flush(void) {
    while (sent < out.size()) {
	int n = write(out.data() + sent, (uint)(out.size() - sent));

	if (n < 0) {
	    erase();
	    return;
	} else if (n == 0) {
	    writeable(output, TIMEOUT);
	    return;
	}
	sent += (size_t)n;
    }
    out.clear();
    sent = 0;
    if (quit) {
	erase();
    } else if (starting) {
	// drop pipelined plaintext so it can't be injected into the session
	starting = false;
	have = pos = 0;
	if (tlsctx.layer(*this))
	    shake();
	else
	    erase();
    } else {
	readable(input, TIMEOUT);
    }
}

void SMTPSinkSocket::input(void) {
    int n;

    if (error() || (n = read(buf.get() + have, BUFSZ - have)) < 0) {
	dlogd(Log::mod(section()), Log::kv(T("status"), msg ==
	    DispatchTimeout ? T("timeout") : T("close")));
	erase();
	return;
    }
    have += (uint)n;
    parse();
    flush();
}

void SMTPSinkSocket::shake(void) {
    int ret;

    if (error() || (ret = handshake(shake, TIMEOUT)) < 0) {
	dlogd(Log::mod(section()), Log::cmd(T("starttls")), Log::error(msg ==
	    DispatchTimeout ? tstring(T("timeout")) : errstr()));
	erase();
    } else if (ret > 0) {
	flush();			// an implicit TLS greeting
    }
}

void SMTPSinkSocket::output(void) {
    if (error()) {
	erase();
	return;
    }
    flush();
}

// only async-signal-safe work here so main notices qflag and stops
static void signal_handler(int) { qflag = true; }

static int fails;

static void check(bool ok,
    source_location loc = source_location::current()) {
    if (!ok) {
	++fails;
	tcerr << T("smtpsink:") << loc.line() << T(": check failed") << endl;
    }
}

class Waiter: public DispatchObj {
public:
    explicit Waiter(Dispatcher &d): DispatchObj(d), cv(mtx) {}

    bool wait(void) {
	const Locker lkr(mtx);

	while (!got)
	    if (!cv.wait(5000))
		return false;
	got = false;
	return true;
    }

    DSP_DECLARE(Waiter, done) {
	const Locker lkr(mtx);

	got = true;
	cv.broadcast();
    }

private:
    Condvar cv;
    bool got = false;
    Lock mtx;
};

// one session for either client; verify adds the unstuffed message length and
// hash to each final reply
template<class C>
static void protocol(C &c, Waiter &w, const Sockaddr (&addrs)[2], bool tls) {
    static constexpr bool async = derived_from<C, AsyncSMTPClient>;
    static constexpr char body[] = "Subject: t\r\n\r\n.dot\r\nhi\r\n";
    const tstring sum(format(T(" len={} hash={:016x}"), sizeof (body) - 1,
	rapid_hash(body, sizeof (body) - 1)));
    const auto open = [&](const Sockaddr &sa, bool implicit) {
	c.tls(implicit);
	if constexpr (async)
	    return c.connect(T("local.test"), { w, Waiter::done }, sa.port(),
		5000) &&
		w.wait() && c.ok();
	else
	    return c.connect(sa, 5000);
    };
    const auto end = [&](const tchar *via) {
	bool ok;

	if constexpr (async)
	    ok = c.enddata({ w, Waiter::done }) && w.wait() && c.ok();
	else
	    ok = c.enddata();
	return ok && tstring_view(c.message()).contains(via) &&
	    tstring_view(c.message()).ends_with(sum);
    };
    const auto add = [&](const tchar *id) {
	if constexpr (async)
	    return c.rcpt(id, { w, Waiter::done }) && w.wait() && c.ok();
	else
	    return c.rcpt(id);
    };
    const auto msg = [&] { return c.data(body, sizeof (body) - 1); };
    const auto txn = [&](initializer_list<const tchar *> to) {
	bool ok = c.pipeline() && c.from(T("a@x.test"));

	for (const tchar *id : to)
	    ok = ok && c.rcpt(id);
	return ok && msg();
    };
    const auto sent = [&](bool ok) {
	if constexpr (async)
	    return ok && w.wait() && c.ok();
	else
	    return ok;
    };
    const auto auth = [&] {
	if constexpr (async)
	    return sent(c.auth(T("u"), T("p"), { w, Waiter::done }));
	else
	    return c.auth(T("u"), T("p"));
    };
    const auto ehlo = [&] {
	if constexpr (async)
	    return sent(c.ehlo(nullptr, { w, Waiter::done }));
	else
	    return c.ehlo();
    };
    const auto lhlo = [&] {
	if constexpr (async)
	    return sent(c.lhlo(nullptr, { w, Waiter::done }));
	else
	    return c.lhlo();
    };
    const auto quit = [&] {
	if constexpr (async)
	    return sent(c.quit({ w, Waiter::done }));
	else
	    return c.quit();
    };
    const auto rset = [&] {
	if constexpr (async)
	    return sent(c.rset({ w, Waiter::done }));
	else
	    return c.rset();
    };
    const auto vrfy = [&](const tchar *id) {
	if constexpr (async)
	    return c.vrfy(id, { w, Waiter::done }) && w.wait() && c.ok();
	else
	    return c.vrfy(id);
    };

    if constexpr (async) {
	check(!c.connect(T("b\xc3"), { w, Waiter::done }));
	check(!c.connect(T("nx.test"), { w, Waiter::done }, addrs[0].port(),
	    5000) || (w.wait() && !c.ok()));
	check(!c.mx(vector<string>(), { w, Waiter::done }));
	check(c.mx(vector<string>{"nx.test", "local.test"}, { w, Waiter::done },
	    addrs[0].port(),
	    5000) && w.wait() && c.ok() && c.code() == 220 && quit());
    }
    check(open(addrs[0], false) && c.code() == 220 && !c.secure());
    check(ehlo() && c.exts_find(T("CHUNKING")) && auth());
    if constexpr (async) {
	check(sent(c.cmd(T("NOOP"), { w, Waiter::done })) && c.code() == 250);
	check(sent(c.xclient(T("NAME=x"), { w, Waiter::done })));
	check(!c.cmd(T("NOOP\r\n"), { w, Waiter::done }));
	check(c.pipeline() && c.from(T("a@x.test")) && c.rcpt(T("b@x.test")) &&
	    !c.from(T("a@x.test")) && rset());
	check(sent(c.helo(nullptr, { w, Waiter::done })) &&
	    !c.exts_find(T("CHUNKING")) && ehlo());
    }
    check(vrfy(T("b@x.test")) && !vrfy(T("b@x.test, bad@x.test")) &&
	c.code() == 550 && (!async || c.results().size() == 2));
    check(txn({ T("b@x.test"), T("bad@x.test") }) && c.results().empty());
    check(end(T("via=BDAT1")) && c.rejected().size() == 1);
    // only the async client holds a pipelined DATA message for its 354
    c.chunking(false);
    check(txn({ T("b@x.test") }) && c.results().empty() == async);
    check(end(T("via=DATA")));
    check(c.pipeline() && c.from(T("a@x.test")) && c.rcpt(T("bad@x.test")));
    check(!(msg() && end(T(""))) && c.code() == 554 && rset());
    check(c.from(T("a@x.test")) && add(T("b@x.test")) && !add(T("bad@x.test")) &&
	msg() && end(T("via=DATA")));
    // without pipeline() the async client sends a command per reply
    check(c.from(T("a@x.test")) && !add(T("bad@x.test")) && rset());
    check(c.from(T("a@x.test")) && c.rcpt(T("b@x.test")) &&
	c.rcpt(T("bad@x.test")) == async &&
	c.data(tstring(body, body + sizeof (body) - 1)) && end(T("via=DATA")) &&
	c.rejected().size() == 1 && (!async || c.results().size() == 5));
    // LMTP: a reply per accepted recipient to DATA and to BDAT LAST
    check(lhlo());
    check(txn({ T("b@x.test"), T("c@x.test") }) && end(T("via=DATA")) &&
	c.results().size() == 6);
    c.chunking(true);
    check(txn({ T("b@x.test"), T("bad@x.test"), T("c@x.test") }) &&
	end(T("via=BDAT1")) && c.results().size() == 6 &&
	c.rejected().size() == 1);
    if (tls) {
	c.starttls(true);
	check(ehlo() && c.secure() && txn({ T("b@x.test") }) &&
	    end(T("via=BDAT1")));
	c.starttls(false);
    }
    if constexpr (async) {
	if (tls) {
	    check(quit() && open(addrs[0], false) &&
		sent(c.starttls({ w, Waiter::done })) && c.secure() &&
		c.extensions().empty() && ehlo() && txn({ T("b@x.test") }) &&
		end(T("via=BDAT1")));
	}
    }
    check(quit());
    if (tls) {
	check(open(addrs[1], true) && c.secure() && c.code() == 220 &&
	    ehlo() && quit());
    }
}

static int unit(Dispatcher &dspr, Config &cfg, bool sync) {
    const tstring hosts(T("smtpsink.hosts"));
    const tchar *sect = SMTPSinkSocket::section();
    Sockaddr addrs[2];
    TLSContext cctx(false);
    Resolver res;
    tstring err;
    bool tls;

    verify = true;
    ofstream(hosts.c_str()) << "127.0.0.1 local.test\n";
    cfg.set(T("hosts"), hosts.c_str(), T("dns.resolver.test"));
    cfg.set(T("nameservers"), T("127.0.0.1:9"), T("dns.resolver.test"));
    cfg.set(T("retransmit"), 0.2, T("dns.resolver.test"));	// macOS drops ICMPs
    cfg.set(T("tls.enable"), true, sect);
    cfg.set(T("tls.verify"), false, sect);
    cfg.set(T("tls.sshkey"), false, sect);
    tls = tlsctx.init(cfg, sect, err) && cctx.init(cfg, sect, err);
    if (!dspr.start(4)) {
	tcerr << T("smtpsink: unable to start") << endl;
	return 1;
    }
    for (auto &a : addrs) {
	WARN_PUSH_DISABLE(26403)
	auto *ls = new SimpleDispatchListenSocket<Dispatcher,
	    SMTPSinkSocket>(dspr);
	WARN_POP()

	if (!ls->listen(Sockaddr(T("127.0.0.1"), (ushort)0, Sockaddr::TCP)) ||
	    !ls->sockname(a)) {
	    tcerr << T("smtpsink: unable to listen") << endl;
	    delete ls;
	    dspr.stop();
	    return 1;
	}
    }
    tlsport = addrs[1].port();
    res.init(dspr, T("test"));
    res.refresh();
    {
	Waiter w(dspr);

	if (sync) {
	    SMTPTLSClient c(cctx);

	    protocol(c, w, addrs, tls);
	} else {
	    AsyncSMTPTLSClient c(dspr, res, cctx);

	    protocol(c, w, addrs, tls);
	}
    }
    dspr.stop();
    (void)tunlink(hosts.c_str());
    if (!fails)
	tcout << T("smtpsink: ok") << endl;
    return fails != 0;
}

int tmain(int argc, const tchar * const argv[]) {
    Config cfg;
    Dispatcher dspr(cfg);
    tstring addr, err;
    usec_t begin, last;
    ulong lastbytes = 0, lastmsgs = 0, stattime = 0;
    SimpleDispatchListenSocket<Dispatcher, SMTPSinkSocket> *lsock;
    uint port = 2525, threads = 32;
    bool sync = false, uflag = false;
#ifndef _WIN32
    struct sigaction sig {};
#endif

    for (int i = 1; i < argc; ++i) {
	if (!tstricmp(argv[i], T("-b"))) {
	    sync = true;
	} else if (!tstricmp(argv[i], T("-d"))) {
	    chunking = false;
	} else if (!tstricmp(argv[i], T("-p")) && i + 1 < argc) {
	    port = atoi<uint>(argv[++i]);
	} else if (!tstricmp(argv[i], T("-s")) && i + 1 < argc) {
	    stattime = atoi<ulong>(argv[++i]) * 1000;
	} else if (!tstricmp(argv[i], T("-t")) && i + 1 < argc) {
	    threads = atoi<uint>(argv[++i]);
	} else if (!tstricmp(argv[i], T("-u"))) {
	    uflag = true;
	} else if (!tstricmp(argv[i], T("-v"))) {
	    verify = true;
	} else {
	    tcerr << T("usage: smtpsink [-b] [-d] [-p port] [-s stattime] ")
		T("[-t threads] [-u] [-v]") << endl;
	    return 1;
	}
    }
    if (uflag)
	return unit(dspr, cfg, sync);
    cfg.set(T("tls.enable"), true, SMTPSinkSocket::section());
    cfg.set(T("tls.sshkey"), false, SMTPSinkSocket::section());
    if (!tlsctx.init(cfg, SMTPSinkSocket::section(), err))
	tcerr << T("smtpsink: STARTTLS disabled: ") << err << endl;
    signal(SIGINT, signal_handler);
#ifndef _WIN32
    sig.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sig, nullptr);
#endif
    addr = std::format(T("*:{}"), port);
    if (!dspr.start(threads, 32 * 1024)) {
	tcerr << T("smtpsink: unable to start") << endl;
	return 1;
    }
    WARN_PUSH_DISABLE(26403)
    lsock = new SimpleDispatchListenSocket<Dispatcher, SMTPSinkSocket>(dspr);
    WARN_POP()
    if (!lsock->listen(Sockaddr(addr.c_str()))) {
	tcerr << T("smtpsink: unable to listen on ") << addr << endl;
	delete lsock;
	dspr.stop();
	return 1;
    }
    begin = last = uticks();
    // short waits so SIGINT is seen promptly with a long stattime
    while (!qflag && !dspr.waitForMain(1000)) {
	usec_t now = uticks();
	ulong b = bytes.load(memory_order_relaxed);
	ulong m = msgs.load(memory_order_relaxed);
	double secs = (double)(now - last) / 1e6;

	if (!stattime || now - last < (usec_t)stattime * 1000)
	    continue;
	tcout << format("{:.0f} msg/s {:.1f} MB/s", (double)(m - lastmsgs) /
	    secs, (double)(b - lastbytes) / secs / 1e6).c_str() << endl;
	last = now;
	lastbytes = b;
	lastmsgs = m;
    }
    dspr.stop();
    tcout << format("{} msgs {} bytes in {:.1f}s", msgs.load(), bytes.load(),
	(double)(uticks() - begin) / 1e6).c_str() << endl;
    return 0;
}
