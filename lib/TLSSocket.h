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

#ifndef TLSSocket_h
#define TLSSocket_h

#include "Config.h"
#include "HTTPClient.h"
#include "HTTPServer.h"
#include "SMTPClient.h"
#include "Socket.h"
#include "Thread.h"

#ifdef _WIN32
struct SChannelCreds;
#else
struct ssl_ctx_st;
#endif

/*
 * OpenSSL (Windows: SChannel) context configured by "tls.*" keys. layer()
 * makes a connected Socket TLS: run Socket::handshake() or
 * DispatchIOSocket::handshake() next. A server without tls.certfile
 * self-signs tls.keyfile, a PEM ~/.ssh/id_* key unless tls.sshkey is false,
 * or an ephemeral tls.keyalg key: EC (P-256, default), ED25519, ED448 or
 * ML-DSA-44/65/87 (post-quantum; many peers can't verify it). Windows uses a
 * persisted "Blister TLS" CNG key and rejects tls.keyalg.
 * Clients verify the peer's chain against the system or tls.cacert* CAs and
 * its host name or IP unless tls.verify is false and resume sessions per host
 * and peer address. init() may be called again to reload. Built without TLS,
 * a server init() with tls.enable and every layer() fail
 */
class BLISTERTLS TLSContext: nocopy {
public:
    struct Info {
	int bits = 0;
	tstring cipher, cn, group, issuer, subject, verify, verifyerr, version;
    };

    explicit TLSContext(bool server = true): srv(server) {}
    ~TLSContext();

    bool enabled(void) const {
	return ctx.load(memory_order_relaxed) != nullptr;
    }
    // layer() with the peer's SNI, then a blocking handshake
    bool handshake(Socket &s, const Sockaddr &peer) const {
	return layer(s, sni(peer).c_str()) && s.handshake() > 0;
    }
    bool init(const Config &cfg, const tchar *sect, tstring &err);
    // host is the client SNI and verified name
    bool layer(Socket &s, const tchar *host = nullptr) const;
    bool server(void) const { return srv; }

    // shared client context: verifies unless reloaded with tls.verify false
    static TLSContext &client(void);
    static Info info(const Socket &s);
    // requested host name for SNI, empty for an address without one
    static const tstring &sni(const Sockaddr &sa) {
	return sa.requestedhost();
    }

private:
#ifdef _WIN32
    atomic<SChannelCreds *> ctx = nullptr;
#else
    atomic<ssl_ctx_st *> ctx = nullptr;
#endif
    mutable RWLock lock;
    const bool srv;
};

// HTTPS when tlsctx is enabled, else plain HTTP
class BLISTERTLS HTTPTLSServer: public HTTPServerSocket {
public:
    using HTTPServerSocket::HTTPServerSocket;

    void start(void) override {
	if (tlsctx.enabled())
	    starttls();
	else
	    HTTPServerSocket::start();
    }
    // TLS over the connection, then serve requests
    void starttls(void);
    // GET /check expecting "OK", with TLS when tlsctx is enabled
    static bool check(const Sockaddr &addr, uint msec, tstring &err);

    static TLSContext tlsctx;

private:
    DSP_DECLARE(HTTPTLSServer, shake);
};

/*
 * HTTPClient that connects with TLS when tls(true) or, if unset, to an https
 * URL or port 443 or 8443, or upgrades a connection with starttls()
 */
class BLISTERTLS HTTPTLSClient: public HTTPClient {
public:
    HTTPTLSClient() = default;
    explicit HTTPTLSClient(TLSContext &ctx): tctx(&ctx) {}

    bool secure(void) const { return sock.layer() != nullptr; }
    // TLS over the current connection, such as a shared fd or proxy tunnel
    bool starttls(void);
    // TLS for later connects
    void tls(bool on) { implicit = on; }

protected:
    bool onconnect(void) override {
	return !wantstls() || ((!proxied() || tunnel()) && starttls());
    }
    bool wantstls(void) const override {
	return implicit.value_or(https || addr.port() == 443 ||
	    addr.port() == 8443);
    }

private:
    TLSContext *tctx = nullptr;
    optional<bool> implicit;
};

// AsyncHTTPClient with TLS at connect for tls(true), an https URL or, if
// neither, port 443 or 8443
class BLISTERTLS AsyncHTTPTLSClient: public AsyncHTTPClient {
public:
    using AsyncHTTPClient::AsyncHTTPClient;
    AsyncHTTPTLSClient(Dispatcher &d, const Sockaddr &sa, TLSContext &ctx):
	AsyncHTTPClient(d, sa), tctx(&ctx) {}
    AsyncHTTPTLSClient(DispatchObj &parent, const Sockaddr &sa, TLSContext &ctx):
	AsyncHTTPClient(parent, sa), tctx(&ctx) {}
    AsyncHTTPTLSClient(Dispatcher &d, Resolver &r, const URL &url):
	AsyncHTTPClient(d, r, url), implicit(url.prot() == T("https")) {}
    AsyncHTTPTLSClient(DispatchObj &parent, Resolver &r, const URL &url):
	AsyncHTTPClient(parent, r, url), implicit(url.prot() == T("https")) {}
    AsyncHTTPTLSClient(Dispatcher &d, Resolver &r, const URL &url,
	TLSContext &ctx): AsyncHTTPTLSClient(d, r, url) { tctx = &ctx; }
    AsyncHTTPTLSClient(DispatchObj &parent, Resolver &r, const URL &url,
	TLSContext &ctx): AsyncHTTPTLSClient(parent, r, url) { tctx = &ctx; }

    // TLS for later connects
    void tls(bool on) { implicit = on; }

protected:
    bool onconnect(Socket &s) override {
	if (!wantstls())
	    return true;
	if (!tctx)
	    tctx = &TLSContext::client();
	return tctx->layer(s, TLSContext::sni(addr).c_str());
    }
    bool wantstls(void) const override {
	return implicit.value_or(addr.port() == 443 || addr.port() == 8443);
    }

private:
    TLSContext *tctx = nullptr;
    optional<bool> implicit;
};

/*
 * SMTP client (B is SMTPClient or AsyncSMTPClient) with implicit TLS (SMTPS)
 * when tls(true) or, if unset, port 465. ehlo() and lhlo() run
 * STARTTLS and greet again when starttls(true) or, if unset, port 587 and
 * fail if the server does not offer it
 */
template<class B>
class SMTPTLSClientT: public B {
public:
    template<class X = B> requires default_initializable<X>
    SMTPTLSClientT(): tctx(&TLSContext::client()) {}
    template<class X = B> requires default_initializable<X>
    explicit SMTPTLSClientT(TLSContext &ctx): tctx(&ctx) {}
    template<class P> requires constructible_from<B, P &>
    explicit SMTPTLSClientT(P &p, TLSContext &ctx = TLSContext::client()):
	B(p), tctx(&ctx) {}
    template<class P> requires constructible_from<B, P &, Resolver &>
    SMTPTLSClientT(P &p, Resolver &r, TLSContext &ctx = TLSContext::client()):
	B(p, r), tctx(&ctx) {}

    using B::ehlo;
    using B::lhlo;

    void context(TLSContext &ctx) { tctx = &ctx; }
    bool ehlo(const tchar *domain = nullptr) { return greet(false, domain); }
    bool lhlo(const tchar *domain = nullptr) { return greet(true, domain); }
    bool secure(void) const { return this->sock.layer() != nullptr; }
    // STARTTLS now: send EHLO again for the new extensions
    bool starttls(void);
    bool starttls(DispatchCallback cb)
	requires derived_from<B, AsyncSMTPClient> { return B::starttls(cb); }
    // STARTTLS in later ehlo() and lhlo() calls
    void starttls(bool on) { upgrade = on; }
    // implicit TLS for later connects
    void tls(bool on) { implicit = on; }

protected:
    // NOLINTNEXTLINE(portability-template-virtual-member-function)
    bool onconnect(void) override {
	return !implicit.value_or(this->peer.port() == 465) ||
	    tctx->layer(this->sock, TLSContext::sni(this->peer).c_str());
    }
    // NOLINTNEXTLINE(portability-template-virtual-member-function)
    bool tlslayer(void) override {
	return tctx->layer(this->sock, TLSContext::sni(this->peer).c_str());
    }
    // NOLINTNEXTLINE(portability-template-virtual-member-function)
    bool tlswanted(void) const override { return upgrading() && !secure(); }

private:
    bool greet(bool lmtp, const tchar *domain);
    bool upgrading(void) const {
	return upgrade.value_or(this->peer.port() == 587);
    }

    TLSContext *tctx;
    optional<bool> implicit, upgrade;
};

using AsyncSMTPTLSClient = SMTPTLSClientT<AsyncSMTPClient>;
using SMTPTLSClient = SMTPTLSClientT<SMTPClient>;

#ifndef BUILD_BLISTERTLS	// MSVC: dllexport and extern are incompatible
extern template class BLISTERTLS SMTPTLSClientT<AsyncSMTPClient>;
extern template class BLISTERTLS SMTPTLSClientT<SMTPClient>;
#endif

#endif // TLSSocket_h
