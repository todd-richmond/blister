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
// Xcode can't probe for OpenSSL; autolink needs -fms-extensions on Darwin
#if defined(BLISTER_TLS_AUTO) && __has_include(<openssl/ssl.h>)
#define BLISTER_TLS
#pragma comment(lib, "crypto")
#pragma comment(lib, "ssl")
#endif
#ifdef BLISTER_TLS
#ifdef _WIN32
#include <fstream>
#define SCHANNEL_USE_BLACKLISTS
#define SECURITY_WIN32
#include <wincrypt.h>
#include <SubAuth.h>
#include <schannel.h>
#include <security.h>
#include <ncrypt.h>
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "ws2_32.lib")
#else
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <unordered_map>
#endif
#endif
#include "Log.h"
#include "TLSSocket.h"

#ifndef BLISTER_TLS
// built without SChannel or OpenSSL: TLS requests fail

TLSContext::~TLSContext() = default;

// TLS-enabled builds replace the context in init() and attach a socket layer.
bool TLSContext::init(const Config &cfg, const tchar *sect, // NOSONAR
    tstring &err) {
    if (srv && cfg.get(T("tls.enable"), false, sect)) {
	err = T("TLS not available");
	return false;
    }
    err.clear();
    return true;
}

TLSContext::Info TLSContext::info(const Socket &) { return {}; }

// cppcheck-suppress constParameterReference
bool TLSContext::layer(Socket &s, const tchar *) const { // NOSONAR
    s.err(EPROTONOSUPPORT);
    return false;
}

#else
static constexpr long CERTDAYS = 3650;	// self-signed: init() never renews

// TLS 1.x minor version or -1
static int protomin(const tstring &ver) {
    static constexpr const tchar *vers[] = {
	T("TLSv1_0"), T("TLSv1_1"), T("TLSv1_2"), T("TLSv1_3")
    };
    const auto *const it = ranges::find(vers, ver);

    return ver.empty() ? 0 : it == ranges::end(vers) ? -1 :
	(int)(it - ranges::begin(vers));
}

#ifdef _WIN32
static constexpr ulong INBUF = 32 * 1024; // over one maximum TLS record
static constexpr wchar_t KEYNAME[] = L"Blister TLS";
static constexpr ulong RECORDS = 4; // encrypted per send

static tstring syserr(long code) {
    wchar_t buf[256];
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM |
	FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)code, 0, buf,
	(DWORD)std::size(buf), nullptr);

    while (n && (buf[n - 1] == L'\n' || buf[n - 1] == L'\r' ||
	buf[n - 1] == L'.'))
	--n;
    if (!n)
	return format(T("error {:#x}"), (ulong)code);
    buf[n] = L'\0';
    return wchartotstring(buf);
}

static bool readfile(const tstring &path, string &data) {
    ifstream in(path.c_str(), ios::binary);

    if (!in)
	return false;
    data.assign(istreambuf_iterator<char>(in), istreambuf_iterator<char>());
    return true;
}

// PEM bundle or one DER certificate
static HCERTSTORE loadcas(const tstring &path) {
    static constexpr char BEGIN[] = "-----BEGIN CERTIFICATE-----";
    static constexpr char END[] = "-----END CERTIFICATE-----";
    string data;
    HCERTSTORE store;
    bool any = false;

    if (!readfile(path, data) || (store = CertOpenStore(
	CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr)) == nullptr)
	return nullptr;
    for (size_t pos = 0; (pos = data.find(BEGIN, pos)) != data.npos; ) {
	size_t end = data.find(END, pos);
	DWORD len = 0;

	if (end == data.npos)
	    break;
	end += sizeof (END) - 1;
	if (CryptStringToBinaryA(data.data() + pos, (DWORD)(end - pos),
	    CRYPT_STRING_BASE64HEADER, nullptr, &len, nullptr, nullptr)) {
	    vector<BYTE> der(len);

	    if (CryptStringToBinaryA(data.data() + pos, (DWORD)(end - pos),
		CRYPT_STRING_BASE64HEADER, der.data(), &len, nullptr,
		nullptr) && CertAddEncodedCertificateToStore(store,
		X509_ASN_ENCODING, der.data(), len, CERT_STORE_ADD_ALWAYS,
		nullptr))
		any = true;
	}
	pos = end;
    }
    if (!any && !data.empty() && CertAddEncodedCertificateToStore(store,
	X509_ASN_ENCODING, (const BYTE *)data.data(), (DWORD)data.size(),
	CERT_STORE_ADD_ALWAYS, nullptr))
	any = true;
    if (!any) {
	CertCloseStore(store, 0);
	return nullptr;
    }
    return store;
}

// a PKCS#12 file, else a subject in the user's personal store
static PCCERT_CONTEXT loadcert(const tstring &path, const tstring &pass,
    bool &imported) {
    constexpr DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    string data;
    PCCERT_CONTEXT cert = nullptr;
    HCERTSTORE store;

    if (readfile(path, data)) {
	CRYPT_DATA_BLOB blob = { (DWORD)data.size(), (BYTE *)data.data() };

	if (!PFXIsPFXBlob(&blob)) {
	    SetLastError(ERROR_INVALID_DATA);	// PFXIsPFXBlob sets none
	    return nullptr;
	}
	// SChannel can't use non-persisted keys: ~SChannelCreds deletes it
	if ((store = PFXImportCertStore(&blob, tstringtowchar(pass),
	    CRYPT_USER_KEYSET | PKCS12_ALWAYS_CNG_KSP)) != nullptr)
	    cert = CertFindCertificateInStore(store, ENC, 0,
		CERT_FIND_HAS_PRIVATE_KEY, nullptr, nullptr);
	imported = cert != nullptr;
    } else if ((store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
	CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG,
	L"MY")) != nullptr) {
	cert = CertFindCertificateInStore(store, ENC, 0,
	    CERT_FIND_SUBJECT_STR_W, tstringtowchar(path), nullptr);
    }
    if (store)
	CertCloseStore(store, 0);
    return cert;
}

static void systime(ULONGLONG off, bool add, SYSTEMTIME &st) {
    FILETIME ft;
    ULONGLONG t;

    GetSystemTimeAsFileTime(&ft);
    t = (ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    t = add ? t + off * 10000000 : t - off * 10000000;
    ft.dwLowDateTime = (DWORD)t;
    ft.dwHighDateTime = (DWORD)(t >> 32);
    FileTimeToSystemTime(&ft, &st);
}

// self-signed cert for a persisted P-256 key reused across runs
static PCCERT_CONTEXT selfsign(void) {
    char ahost[256] = {};
    BYTE ip4[4] = { 127, 0, 0, 1 }, ip6[16] = {}, name[512];
    CERT_ALT_NAME_ENTRY alt[4] = {};
    CERT_ALT_NAME_INFO altinfo = { 4, alt };
    CRYPT_ALGORITHM_IDENTIFIER alg = {};
    PCCERT_CONTEXT cert = nullptr;
    SYSTEMTIME end, start;
    CERT_EXTENSION ext = {};
    CERT_EXTENSIONS exts = { 1, &ext };
    wstring host;
    NCRYPT_KEY_HANDLE key = 0;
    CRYPT_KEY_PROV_INFO kpi = {};
    wchar_t localhost[] = L"localhost";
    DWORD namelen = sizeof (name), sanlen = 0;
    NCRYPT_PROV_HANDLE prov = 0;
    BYTE *san = nullptr;
    SECURITY_STATUS st;

    if (gethostname(ahost, sizeof (ahost) - 1) || !ahost[0])
	strcpy(ahost, "localhost");
    host = achartowstring(ahost);
    if ((st = NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0)) !=
	ERROR_SUCCESS) {
	SetLastError((DWORD)st);
	return nullptr;
    }
    if (NCryptOpenKey(prov, &key, KEYNAME, 0, 0) != ERROR_SUCCESS) {
	key = 0;
	if ((st = NCryptCreatePersistedKey(prov, &key,
	    BCRYPT_ECDSA_P256_ALGORITHM, KEYNAME, 0, 0)) == ERROR_SUCCESS)
	    st = NCryptFinalizeKey(key, 0);
	if (st != ERROR_SUCCESS) {
	    if (key)
		NCryptFreeObject(key);
	    NCryptFreeObject(prov);
	    SetLastError((DWORD)st);
	    return nullptr;
	}
    }
    ip6[15] = 1;
    alt[0].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    alt[0].pwszDNSName = host.data();
    alt[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    alt[1].pwszDNSName = localhost;
    alt[2].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    alt[2].IPAddress = { sizeof (ip4), ip4 };
    alt[3].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    alt[3].IPAddress = { sizeof (ip6), ip6 };
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &altinfo,
	CRYPT_ENCODE_ALLOC_FLAG, nullptr, &san, &sanlen) &&
	CertStrToNameW(X509_ASN_ENCODING, (L"CN=" + host).c_str(),
	CERT_X500_NAME_STR, nullptr, name, &namelen, nullptr)) {
	CERT_NAME_BLOB subj = { namelen, name };

	ext.pszObjId = (LPSTR)szOID_SUBJECT_ALT_NAME2;
	ext.Value = { sanlen, san };
	kpi.pwszContainerName = (LPWSTR)KEYNAME;
	kpi.pwszProvName = (LPWSTR)MS_KEY_STORAGE_PROVIDER;
	alg.pszObjId = (LPSTR)szOID_ECDSA_SHA256;
	systime(3600, false, start);
	systime((ULONGLONG)CERTDAYS * 86400, true, end);
	cert = CertCreateSelfSignCertificate(key, &subj, 0, &kpi, &alg, &start,
	    &end, &exts);
    }
    LocalFree(san);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    return cert;
}

struct SChannelCreds: RefCount {
    SChannelCreds() { SecInvalidateHandle(&h) }	// macro ends in ;
    ~SChannelCreds() {
	if (SecIsValidHandle(&h))
	    FreeCredentialsHandle(&h);
	if (cert && imported)
	    dropkey(cert);
	if (cert)
	    CertFreeCertificateContext(cert);
	if (engine)
	    CertFreeCertificateChainEngine(engine);
	if (roots)
	    CertCloseStore(roots, 0);
    }

    PCCERT_CONTEXT cert = nullptr;
    HCERTCHAINENGINE engine = nullptr; // tls.cacertfile roots, else system
    CredHandle h;
    bool imported = false, mutual = false, verify = false;
    HCERTSTORE roots = nullptr;

private:
    static void dropkey(PCCERT_CONTEXT c) {
	HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key;
	DWORD spec;
	BOOL owned;

	if (CryptAcquireCertificatePrivateKey(c,
	    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
	    nullptr, &key, &spec, &owned) && owned)
	    NCryptDeleteKey(key, 0);		// also frees the handle
    }
};

static void ctxfree(SChannelCreds *c) {
    if (c && c->release())
	delete c;
}

// 0 or the chain and name policy error
static DWORD verifychain(const SChannelCreds &c, PCCERT_CONTEXT cert,
    const wchar_t *name, bool client) {
    LPSTR usage[] = { (LPSTR)(client ? szOID_PKIX_KP_CLIENT_AUTH :
	szOID_PKIX_KP_SERVER_AUTH) };
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    HTTPSPolicyCallbackData https = {};
    CERT_CHAIN_PARA para = {};
    CERT_CHAIN_POLICY_PARA ppara = {};
    CERT_CHAIN_POLICY_STATUS pstat = {};
    DWORD ret;

    para.cbSize = sizeof (para);
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
    if (!CertGetCertificateChain(c.engine, cert, nullptr, cert->hCertStore,
	&para, 0, nullptr, &chain))
	return GetLastError();
    https.cbStruct = sizeof (https);
    https.dwAuthType = client ? AUTHTYPE_CLIENT : AUTHTYPE_SERVER;
    https.pwszServerName = (wchar_t *)name;
    ppara.cbSize = sizeof (ppara);
    ppara.pvExtraPolicyPara = &https;
    pstat.cbSize = sizeof (pstat);
    ret = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain,
	&ppara, &pstat) ? pstat.dwError : GetLastError();
    CertFreeCertificateChain(chain);
    return ret;
}

/*
 * SChannel stream installed on a SocketBuf. Records are decrypted in place
 * in ibuf and up to RECORDS are encrypted into obuf per send. A blocked send
 * keeps its records and reports them on the caller's retry of the same data
 */
class DLL_LOCAL TLSLayer: public SocketLayer {
public:
    TLSLayer(SChannelCreds *c, socket_t s, bool server, const tstring &name,
	bool hostname): creds(c), fd(s),
	ibuf(make_unique_for_overwrite<char[]>(INBUF)), sni(hostname),
	srv(server), target(tstringtowstring(name)) {
	SecInvalidateHandle(&ctxt)		// macro ends in ;
    }
    ~TLSLayer() override {
	if (SecIsValidHandle(&ctxt))
	    DeleteSecurityContext(&ctxt);
	ctxfree(creds);
    }

    tstring errstr(void) const override { return tlserr; }
    long handshake(const Socket &s) override;
    ssize_t read(const Socket &s, void *buf, ulong len) override;
    void shutdown(void) override;
    uint state(void) const override {
	// whole record buffered
	bool rec = ilen >= 5 && ilen >= 5 + ((ulong)(uchar)ibuf[3] << 8 |
	    (uchar)ibuf[4]);

	return flags | (dlen || rec ? to_underlying(Pending) : 0U);
    }
    ssize_t write(const Socket &s, const iovec *iov, int count) override;

private:
    friend class TLSContext;

    void append(const void *p, ulong len) {
	reserve(olen + len);
	memcpy(obuf.get() + olen, p, len);	// NOSONAR: reserved above
	olen += len;
    }
    bool checkpeer(void);
    void compact(void);
    SECURITY_STATUS decrypt(void);
    long fail(const Socket &s, const tstring &err) {
	tlserr = err;
	s.err(EPROTO);
	return -1;
    }
    long flush(const Socket &s);
    long recvmore(const Socket &s);
    void reserve(ulong cap);
    SECURITY_STATUS step(void);

    SChannelCreds *creds;
    CtxtHandle ctxt;
    bool anon = false, done = false, renego = false;
    char *dptr = nullptr;
    ulong dlen = 0, ilen = 0, ocap = 0, olen = 0, ooff = 0, pend = 0;
    socket_t fd;
    uint flags = 0;
    unique_ptr<char[]> ibuf, obuf;
    const bool sni, srv;
    SecPkgContext_StreamSizes sizes = {};
    wstring target;
    tstring tlserr, verify, verifyerr;
    ulong xlen = 0, xoff = 0;
};

// chain and name check that only rejects when verifying
bool TLSLayer::checkpeer(void) {
    PCCERT_CONTEXT cert = nullptr;
    DWORD e;

    if (!srv && !creds->verify) {
	verify = T("NOT");
	return true;
    }
    if (QueryContextAttributesW(&ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT,
	&cert) != SEC_E_OK || !cert) {
	verify = creds->verify || creds->mutual ? T("NO") : T("NOT");
	if (!creds->verify)
	    return true;
	tlserr = T("no peer certificate");
	return false;
    }
    e = verifychain(*creds, cert, srv || target.empty() ? nullptr :
	target.c_str(), srv);
    CertFreeCertificateContext(cert);
    if (!e) {
	verify = T("OK");
	return true;
    }
    verify = T("FAIL");
    verifyerr = syserr((long)e);
    tlserr = T("certificate verify failed: ") + verifyerr;
    return !creds->verify;
}

void TLSLayer::compact(void) {
    if (xlen)
	memmove(ibuf.get(), ibuf.get() + xoff, xlen);
    ilen = xlen;
    xlen = 0;
}

SECURITY_STATUS TLSLayer::decrypt(void) {
    SecBuffer b[4] = {
	{ ilen, SECBUFFER_DATA, ibuf.get() }, { 0, SECBUFFER_EMPTY, nullptr },
	{ 0, SECBUFFER_EMPTY, nullptr }, { 0, SECBUFFER_EMPTY, nullptr }
    };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    SECURITY_STATUS st = DecryptMessage(&ctxt, &d, 0, nullptr);

    if (st != SEC_E_OK && st != SEC_I_RENEGOTIATE &&
	st != SEC_I_CONTEXT_EXPIRED)
	return st;
    xlen = 0;
    for (const SecBuffer &sb : b) {
	if (sb.BufferType == SECBUFFER_DATA) {
	    dptr = (char *)sb.pvBuffer;
	    dlen = sb.cbBuffer;
	} else if (sb.BufferType == SECBUFFER_EXTRA) {
	    xoff = ilen - sb.cbBuffer;
	    xlen = sb.cbBuffer;
	}
    }
    if (!dlen)
	compact();
    return st;
}

long TLSLayer::flush(const Socket &s) {
    while (ooff < olen) {
	int n = ::send(fd, obuf.get() + ooff, (int)(olen - ooff), 0);

	if (n <= 0) {
	    s.err(sockerrno());
	    return -1;
	}
	ooff += (ulong)n;
    }
    olen = ooff = 0;
    return 1;
}

long TLSLayer::handshake(const Socket &s) {
    for (;;) {
	SECURITY_STATUS st;

	if (olen && flush(s) < 0) {
	    flags = 0;
	    return -1;
	}
	if (done) {
	    flags = 0;
	    return 1;
	}
	// a client starts without input
	st = ilen || (!srv && !SecIsValidHandle(&ctxt)) ? step() :
	    SEC_E_INCOMPLETE_MESSAGE;
	if (st == SEC_E_OK) {
	    if ((st = QueryContextAttributesW(&ctxt, SECPKG_ATTR_STREAM_SIZES,
		&sizes)) != SEC_E_OK)
		return fail(s, syserr(st));
	    reserve(RECORDS * (sizes.cbHeader + sizes.cbMaximumMessage +
		sizes.cbTrailer));
	    if (!checkpeer())
		return fail(s, tlserr);
	    done = true;
	} else if (st == SEC_E_INCOMPLETE_MESSAGE) {
	    long ret = recvmore(s);

	    if (ret <= 0) {
		flags = WriteReads;
		return ret;
	    }
	} else if (st == SEC_I_INCOMPLETE_CREDENTIALS && !anon) {
	    anon = true;	// no client cert: step() kept the input to retry
	} else if (st != SEC_I_CONTINUE_NEEDED) {
	    if (olen)
		(void)flush(s);
	    return fail(s, syserr(st));
	}
    }
}

ssize_t TLSLayer::read(const Socket &s, void *buf, ulong len) {
    for (;;) {
	SECURITY_STATUS st;

	if (dlen) {
	    ulong n = min(len, dlen);

	    memcpy(buf, dptr, n);
	    dptr += n;
	    if (!(dlen -= n))
		compact();
	    flags &= ~ReadWrites;
	    return (ssize_t)n;
	}
	// post-handshake reply
	if (olen && flush(s) < 0) {
	    flags |= ReadWrites;
	    return -1;
	}
	if (!ilen)
	    st = SEC_E_INCOMPLETE_MESSAGE;
	else
	    st = renego ? step() : decrypt();
	switch (st) {
	case SEC_E_OK:
	    renego = false;
	    break;
	case SEC_I_CONTINUE_NEEDED:
	    break;
	case SEC_I_CONTEXT_EXPIRED:
	    return 0;
	case SEC_I_RENEGOTIATE:
	    // TLS 1.3 tickets and key updates go to the handshake
	    renego = true;
	    break;
	case SEC_E_INCOMPLETE_MESSAGE:
	    if (long ret = recvmore(s); ret <= 0) {
		flags &= ~ReadWrites;
		return ret;
	    }
	    break;
	default:
	    return fail(s, syserr(st));
	}
    }
}

// a short or blocked recv means the socket is empty
long TLSLayer::recvmore(const Socket &s) {
    const int want = (int)(INBUF - ilen);
    int n;

    if (ilen == INBUF)
	return fail(s, T("TLS record too large"));
    if ((n = ::recv(fd, ibuf.get() + ilen, want, 0)) > 0)
	ilen += (ulong)n;
    else if (n < 0)
	s.err(sockerrno());
    flags = (n > 0 ? n < want : n < 0 && blocked(s.err())) ? flags |
	Drained : flags & ~Drained;
    return n;
}

void TLSLayer::reserve(ulong cap) {
    char *p;

    if (cap <= ocap)
	return;
    p = new char[cap];
    if (olen)
	memcpy(p, obuf.get(), olen);
    obuf.reset(p);
    ocap = cap;
}

// one-way close_notify: don't wait for the peer's
void TLSLayer::shutdown(void) {
    DWORD type = SCHANNEL_SHUTDOWN;
    SecBuffer b = { sizeof (type), SECBUFFER_TOKEN, &type };
    SecBufferDesc d = { SECBUFFER_VERSION, 1, &b };

    if (!done || ApplyControlToken(&ctxt, &d) != SEC_E_OK)
	return;
    ilen = 0;
    (void)step();
    if (olen > ooff)
	(void)::send(fd, obuf.get() + ooff, (int)(olen - ooff), 0);
    olen = ooff = 0;
}

// one handshake call on ibuf: output is queued and unused input kept
SECURITY_STATUS TLSLayer::step(void) {
    constexpr ULONG ASC = ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY |
	ASC_REQ_EXTENDED_ERROR | ASC_REQ_REPLAY_DETECT |
	ASC_REQ_SEQUENCE_DETECT | ASC_REQ_STREAM;
    // checkpeer() verifies the server
    constexpr ULONG ISC = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY |
	ISC_REQ_EXTENDED_ERROR | ISC_REQ_MANUAL_CRED_VALIDATION |
	ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM;
    ULONG attr;
    SecBuffer ib[2] = {
	{ ilen, SECBUFFER_TOKEN, ibuf.get() }, { 0, SECBUFFER_EMPTY, nullptr }
    };
    SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
    SecBuffer ob[2] = {
	{ 0, SECBUFFER_TOKEN, nullptr }, { 0, SECBUFFER_ALERT, nullptr }
    };
    SecBufferDesc od = { SECBUFFER_VERSION, 2, ob };
    PCtxtHandle cur = SecIsValidHandle(&ctxt) ? &ctxt : nullptr;
    SECURITY_STATUS st;

    if (srv)
	st = AcceptSecurityContext(&creds->h, cur, ilen ? &id : nullptr, ASC |
	    (creds->mutual ? ASC_REQ_MUTUAL_AUTH : 0), 0, &ctxt, &od, &attr,
	    nullptr);
    else
	st = InitializeSecurityContextW(&creds->h, cur, sni ? target.data() :
	    nullptr, ISC | (anon ? ISC_REQ_USE_SUPPLIED_CREDS : 0), 0, 0,
	    ilen ? &id : nullptr, 0, &ctxt, &od, &attr, nullptr);
    for (const SecBuffer &b : ob) {
	if (!b.pvBuffer)
	    continue;
	if (b.cbBuffer && (b.BufferType == SECBUFFER_TOKEN || FAILED(st)))
	    append(b.pvBuffer, b.cbBuffer);
	FreeContextBuffer(b.pvBuffer);
    }
    if (st != SEC_E_INCOMPLETE_MESSAGE && st != SEC_I_INCOMPLETE_CREDENTIALS &&
	ilen) {
	if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer) {
	    memmove(ibuf.get(), ibuf.get() + ilen - ib[1].cbBuffer,
		ib[1].cbBuffer);
	    ilen = ib[1].cbBuffer;
	} else {
	    ilen = 0;
	}
    }
    return st;
}

ssize_t TLSLayer::write(const Socket &s, const iovec *iov, int count) {
    const ulong rec = sizes.cbHeader + sizes.cbMaximumMessage +
	sizes.cbTrailer;
    ulong off = 0;
    ssize_t out = 0;
    int i = 0;

    flags &= ~WriteReads;
    if (olen && flush(s) < 0)
	return -1;
    // read() may have sent them
    if (pend) {
	out = (ssize_t)pend;
	pend = 0;
	return out;
    }
    for (;;) {
	ulong batch = 0;

	while (i < count && olen + rec <= ocap) {
	    SecBuffer b[4];
	    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
	    char *hdr = obuf.get() + olen, *data = hdr + sizes.cbHeader;
	    ulong n = 0;
	    SECURITY_STATUS st;

	    while (i < count && n < sizes.cbMaximumMessage) {
		ulong sz = min((ulong)iov[i].iov_len - off,
		    sizes.cbMaximumMessage - n);

		if (sz)
		    memcpy(data + n, (const char *)iov[i].iov_base + off, sz);
		n += sz;
		if ((off += sz) == (ulong)iov[i].iov_len) {
		    ++i;
		    off = 0;
		}
	    }
	    if (!n)
		break;
	    b[0] = { sizes.cbHeader, SECBUFFER_STREAM_HEADER, hdr };
	    b[1] = { n, SECBUFFER_DATA, data };
	    b[2] = { sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, data + n };
	    b[3] = { 0, SECBUFFER_EMPTY, nullptr };
	    if ((st = EncryptMessage(&ctxt, 0, &d, 0)) != SEC_E_OK) {
		olen = ooff = 0;
		return fail(s, syserr(st));
	    }
	    olen += b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
	    batch += n;
	}
	if (!batch)
	    return out;
	if (flush(s) < 0) {
	    pend = batch;
	    return out ? out : -1;
	}
	out += (ssize_t)batch;
    }
}

static SChannelCreds *newctx(const Config &cfg, const tchar *sect,
    bool server, bool verify, tstring &err, tstring &keysrc) {
    auto c = make_unique<SChannelCreds>();
    tstring cafile = cfg.get(T("tls.cacertfile"), nullptr, sect);
    tstring certfile = cfg.get(T("tls.certfile"), nullptr, sect);
    tstring minver = cfg.get(T("tls.proto_min"), T("TLSv1_2"), sect);
    SCH_CREDENTIALS sc = {};
    SECURITY_STATUS st;
    TLS_PARAMETERS tp = {};
    const int ver = protomin(minver);
    const auto fail = [&](const tchar *msg, long code) {
	err = msg;
	err += T(": ");
	err += syserr(code);
	return nullptr;
    };

    for (const tchar *key : { T("tls.cacertpath"), T("tls.cipherlist"),
	T("tls.ciphersuites"), T("tls.crlpath"), T("tls.groups"),
	T("tls.keyalg"), T("tls.keyfile"), T("tls.options") }) {
	if (!cfg.get(key, nullptr, sect).empty()) {
	    err = key;
	    err += T(" is not supported by SChannel");
	    return nullptr;
	}
    }
    if (ver < 0) {
	err = T("unknown tls.proto_min");
	return nullptr;
    }
    tp.grbitDisabledProtocols = SP_PROT_SSL2 | SP_PROT_SSL3 |
	(ver > 0 ? SP_PROT_TLS1_0 : 0) | (ver > 1 ? SP_PROT_TLS1_1 : 0) |
	(ver > 2 ? SP_PROT_TLS1_2 : 0);
    if (!cafile.empty()) {
	CERT_CHAIN_ENGINE_CONFIG ecfg = {};

	if ((c->roots = loadcas(cafile)) == nullptr)
	    return fail(T("cannot load tls.cacertfile"), (long)GetLastError());
	ecfg.cbSize = sizeof (ecfg);
	ecfg.hExclusiveRoot = c->roots;
	if (!CertCreateCertificateChainEngine(&ecfg, &c->engine))
	    return fail(T("cannot load tls.cacertfile"), (long)GetLastError());
    }
    if (!certfile.empty()) {
	if ((c->cert = loadcert(certfile, cfg.get(T("tls.password"), nullptr,
	    sect), c->imported)) == nullptr)
	    return fail(T("cannot load tls.certfile"), (long)GetLastError());
	keysrc = certfile;
    } else if (server) {
	if ((c->cert = selfsign()) == nullptr)
	    return fail(T("cannot create self-signed certificate"),
		(long)GetLastError());
	keysrc = wchartotstring(KEYNAME);
    }
    c->mutual = server && cfg.get(T("tls.request_cert"), false, sect);
    c->verify = verify;
    sc.dwVersion = SCH_CREDENTIALS_VERSION;
    if (c->cert) {
	sc.cCreds = 1;
	sc.paCred = &c->cert;
    }
    // trusted client cert issuers
    if (server)
	sc.hRootStore = c->roots;
    // servers only report client certs, never map them to accounts
    sc.dwFlags = SCH_USE_STRONG_CRYPTO | (server ? SCH_CRED_NO_SYSTEM_MAPPER :
	SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS);
    sc.cTlsParameters = 1;
    sc.pTlsParameters = &tp;
    if ((st = AcquireCredentialsHandleW(nullptr, (LPWSTR)UNISP_NAME_W,
	server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND, nullptr, &sc,
	nullptr, nullptr, &c->h, nullptr)) != SEC_E_OK)
	return fail(T("cannot create TLS credentials"), st);
    return c.release();
}

TLSContext::Info TLSContext::info(const Socket &s) {
    wchar_t buf[256];
    PCCERT_CONTEXT cert = nullptr;
    SecPkgContext_CipherInfo ci = {};
    SecPkgContext_ConnectionInfo conn = {};
    Info i;
    TLSLayer *l = static_cast<TLSLayer *>(s.layer());

    if (!l)
	return i;
    if (QueryContextAttributesW(&l->ctxt, SECPKG_ATTR_CONNECTION_INFO,
	&conn) == SEC_E_OK) {
	i.bits = (int)conn.dwCipherStrength;
	i.version = conn.dwProtocol & SP_PROT_TLS1_3 ? T("TLSv1.3") :
	    conn.dwProtocol & SP_PROT_TLS1_2 ? T("TLSv1.2") :
	    conn.dwProtocol & SP_PROT_TLS1_1 ? T("TLSv1.1") :
	    conn.dwProtocol & SP_PROT_TLS1_0 ? T("TLSv1") : T("unknown");
    }
    if (QueryContextAttributesW(&l->ctxt, SECPKG_ATTR_CIPHER_INFO, &ci) ==
	SEC_E_OK) {
	i.cipher = wchartotstring(ci.szCipherSuite);
	i.group = wchartotstring(ci.szExchange);
    }
    i.verify = l->verify;
    i.verifyerr = l->verifyerr;
    if (QueryContextAttributesW(&l->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT,
	&cert) != SEC_E_OK || !cert)
	return i;
    CertNameToStrW(X509_ASN_ENCODING, &cert->pCertInfo->Subject,
	CERT_X500_NAME_STR, buf, (DWORD)std::size(buf));
    i.subject = wchartotstring(buf);
    CertNameToStrW(X509_ASN_ENCODING, &cert->pCertInfo->Issuer,
	CERT_X500_NAME_STR, buf, (DWORD)std::size(buf));
    i.issuer = wchartotstring(buf);
    if (CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0,
	(void *)szOID_COMMON_NAME, buf, (DWORD)std::size(buf)) > 1)
	i.cn = wchartotstring(buf);
    CertFreeCertificateContext(cert);
    return i;
}

bool TLSContext::layer(Socket &s, const tchar *host) const {
    SChannelCreds *c;
    tstring name(host ? host : T(""));
    Sockaddr sa;

    lock.lock_shared();
    if ((c = ctx.load(memory_order_relaxed)) != nullptr)
	c->reference();
    lock.unlock_shared();
    if (!c) {
	s.err(EPROTO);
	return false;
    }
    // no name: the cert must list the peer IP
    if (!srv && name.empty() && c->verify) {
	if (!s.peername(sa) || (name = sa.ip()).empty()) {
	    ctxfree(c);
	    s.err(EPROTO);
	    return false;
	}
    }
    s.layer(new TLSLayer(c, s.fd(), srv, name, host && *host));
    return true;
}

#else

template<class C, void (*F)(C *)> struct sslfree {
    void operator ()(C *p) const { F(p); }
};
using bn_ptr = unique_ptr<BIGNUM, sslfree<BIGNUM, BN_free>>;
using ctx_ptr = unique_ptr<SSL_CTX, sslfree<SSL_CTX, SSL_CTX_free>>;
using key_ptr = unique_ptr<EVP_PKEY, sslfree<EVP_PKEY, EVP_PKEY_free>>;
using name_ptr = unique_ptr<X509_NAME, sslfree<X509_NAME, X509_NAME_free>>;
using x509_ptr = unique_ptr<X509, sslfree<X509, X509_free>>;

static constexpr auto ctxfree = SSL_CTX_free;
static BIO_METHOD *biometh;
static atomic_bool sslinit;

// newctx() skips OpenSSL's atexit cleanup: fini runs after static destructors
// so live sockets in static objects never see a freed BIO method
__attribute__((destructor)) static void sslfini(void) {
    if (!sslinit.load(memory_order_relaxed))
	return;
    BIO_meth_free(biometh);
    OPENSSL_cleanup();
}

// drain the thread's OpenSSL error queue
static tstring sslerrors(void) {
    char buf[256];
    tstring s;

    while (ulong e = ERR_get_error()) {
	const char *r = ERR_reason_error_string(e);

	if (!r) {
	    ERR_error_string_n(e, buf, sizeof (buf));
	    r = buf;
	}
	if (!s.empty())
	    s += T(": ");
	s += achartotstring(r);
    }
    return s;
}

static string confstr(const Config &cfg, const strkey &key, const tchar *sect) {
    return tstringtoastring(cfg.get(key, nullptr, sect));
}

static EVP_PKEY *readkey(const char *path) {
    BIO *bio = BIO_new_file(path, "r");
    EVP_PKEY *key;

    if (!bio)
	return nullptr;
    // never prompt: encrypted keys fail
    key = PEM_read_bio_PrivateKey(bio, nullptr, [](char *, int, int,
	void *) { return 0; }, nullptr);
    BIO_free(bio);
    return key;
}

// tls.keyalg values: all but EC take no keygen parameters
static constexpr const char *ephkeys[] = { "EC", "ED25519", "ED448",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

// PEM ~/.ssh keys, else ephemeral: OpenSSL can't parse OPENSSH format keys
static EVP_PKEY *defaultkey(tstring &src, bool ssh, const string &alg) {
    const char *home = ssh ? getenv("HOME") : nullptr;

    if (home) {
	for (const char *name : { "id_ed25519", "id_ecdsa", "id_rsa" }) {
	    string path = format("{}/.ssh/{}", home, name);

	    if (EVP_PKEY *key = readkey(path.c_str())) {
		src = achartotstring(path);
		return key;
	    }
	    ERR_clear_error();	// a later success must not report this
	}
    }
    src = T("ephemeral");
    return alg == ephkeys[0] ?
	EVP_PKEY_Q_keygen(nullptr, nullptr, alg.c_str(), "P-256") :
	EVP_PKEY_Q_keygen(nullptr, nullptr, alg.c_str());
}

static X509 *selfsign(EVP_PKEY *key) {
    char host[256] = {};
    x509_ptr x(X509_new());
    bn_ptr bn(BN_new());
    X509_EXTENSION *ext;
    int added;
    name_ptr name(X509_NAME_new());
    X509V3_CTX v3;

    if (gethostname(host, sizeof (host) - 1) || !*host)
	strcpy(host, "localhost");
    if (!x || !name || !bn ||
	!BN_rand(bn.get(), 63, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) ||
	!BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(x.get())) ||
	!X509_set_version(x.get(), X509_VERSION_3) ||
	!X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600) ||
	!X509_gmtime_adj(X509_getm_notAfter(x.get()), CERTDAYS * 86400) ||
	!X509_set_pubkey(x.get(), key) || !X509_NAME_add_entry_by_txt(
	name.get(), "CN", MBSTRING_ASC, (const uchar *)host, -1, -1, 0) ||
	!X509_set_subject_name(x.get(), name.get()) ||
	!X509_set_issuer_name(x.get(), name.get()))
	return nullptr;
    X509V3_set_ctx(&v3, x.get(), x.get(), nullptr, nullptr, 0);
    ext = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name, format(
	"DNS:{},DNS:localhost,IP:127.0.0.1,IP:::1", host).c_str());
    if (!ext)
	return nullptr;
    added = X509_add_ext(x.get(), ext, -1);
    X509_EXTENSION_free(ext);
    if (!added)
	return nullptr;
    // null digest: the key type's default (SHA-256 for EC/RSA, none for EdDSA)
    if (!X509_sign(x.get(), key, nullptr))
	return nullptr;
    return x.release();
}

/*
 * SSL wrapper installed on a SocketBuf. Each blocked op records the
 * opposite event it waits for so DispatchSocket polls for that instead
 */
class DLL_LOCAL TLSLayer: public SocketLayer {
public:
    explicit TLSLayer(SSL *s): ssl(s) {
	BIO *b = SSL_get_rbio(ssl);

	if (active.fetch_add(1, memory_order_relaxed) >= 128)
	    SSL_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS);
	BIO_set_callback_ex(b, onread);
	BIO_set_callback_arg(b, (char *)this);
    }
    ~TLSLayer() override {
	SSL_free(ssl);
	active.fetch_sub(1, memory_order_relaxed);
    }

    tstring errstr(void) const override { return tlserr; }
    long handshake(const Socket &s) override;
    bool ktls(void) const override { return ktlstx; }
    ssize_t read(const Socket &s, void *buf, ulong len) override;
    ssize_t sendfile(const Socket &s, int fd, off_t *off, size_t len) override;
    static bool setfd(SSL *ssl, int fd);
    // one-way close_notify: don't wait for the peer's
    void shutdown(void) override {
	if (SSL_is_init_finished(ssl))
	    (void)SSL_shutdown(ssl);
	ERR_clear_error();
    }
    uint state(void) const override {
	return (flags & ~Partial) | (!(flags & Partial) && SSL_has_pending(ssl)
	    ? (uint)Pending : 0U);
    }
    ssize_t write(const Socket &s, const iovec *iov, int count) override {
	if (count > 1)
	    return gather(s, iov, count);
	return iov[0].iov_len ? send(s, iov[0].iov_base, iov[0].iov_len) : 0;
    }

    string key; // client session cache key
    SSL *const ssl;

private:
    enum class Op: uchar { Handshake, Read, Write };

    // a read blocked mid-record so buffered bytes can't complete one yet
    static constexpr uint Partial = 0x100;

    // ERR_clear_error() frees every slot, but the queue is usually empty
    static __forceinline void clearerrors(void) {
	if (UNLIKELY(ERR_peek_error()))
	    ERR_clear_error();
    }
    long fail(const Socket &s, int ret, Op op);
    __attribute__((noinline)) ssize_t gather(const Socket &s, const iovec *iov,
	int count);
    long send(const Socket &s, const void *buf, ulong len);
    static long onread(BIO *b, int op, const char *, size_t len, int, long,
	int ret, size_t *done);
    // EOF enables SSL_OP_IGNORE_UNEXPECTED_EOF; a failed flush fails writes
    static long sockctrl(BIO *b, int cmd, long, void *) {
	return cmd == BIO_CTRL_EOF ? BIO_test_flags(b, BIO_FLAGS_IN_EOF) != 0 :
	    cmd == BIO_CTRL_FLUSH;
    }
    static int sockread(BIO *b, char *buf, size_t len, size_t *done);
    static int sockwrite(BIO *b, const char *buf, size_t len, size_t *done);

    static inline atomic_uint active = 0;
    uint flags = 0;
    bool ktlsrx = false, ktlstx = false;
    tstring tlserr;
};

long TLSLayer::fail(const Socket &s, int ret, Op op) {
    switch (SSL_get_error(ssl, ret)) {
    case SSL_ERROR_WANT_READ:
	flags = op == Op::Read ? (flags & ~ReadWrites) | Partial : op ==
	    Op::Write ? flags | WriteReads : WriteReads;
	s.err(EAGAIN);
	return -1;
    case SSL_ERROR_WANT_WRITE:
	flags = op == Op::Read ? flags | ReadWrites : op == Op::Write ?
	    flags & ~WriteReads : 0;
	s.err(EAGAIN);
	return -1;
    case SSL_ERROR_ZERO_RETURN:
	return 0;
    case SSL_ERROR_SYSCALL: {
	const int e = sockerrno();	// before ERR_clear_error() can reset it

	ERR_clear_error();
	if (!e)
	    return 0;
	s.err(e);
	return -1;
    }
    default:
	tlserr = sslerrors();
	s.err(EPROTO);
	return -1;
    }
}

long TLSLayer::handshake(const Socket &s) {
    int ret;

    clearerrors();
    if ((ret = SSL_do_handshake(ssl)) == 1) {
	flags = 0;
	ktlsrx = BIO_ctrl(SSL_get_rbio(ssl), BIO_CTRL_GET_KTLS_RECV, 0,
	    nullptr) > 0;
	ktlstx = BIO_get_ktls_send(SSL_get_wbio(ssl));
	return 1;
    }
    return fail(s, ret, Op::Handshake);
}

// a short or blocked fd read means read-ahead emptied the socket, but
// kernel TLS (KTLS) reads stop at one record
long TLSLayer::onread(BIO *b, int op, const char *, size_t len, int, long,
    // cppcheck-suppress constParameterCallback
    int ret, size_t *done) { // NOLINT(readability-non-const-parameter)
    if (op == (BIO_CB_READ | BIO_CB_RETURN)) {
	auto *l = (TLSLayer *)BIO_get_callback_arg(b);

	l->flags = (ret > 0 ? *done < len && !l->ktlsrx : BIO_should_retry(b)) ?
	    l->flags | Drained : l->flags & ~Drained;
    }
    return ret;
}

ssize_t TLSLayer::read(const Socket &s, void *buf, ulong len) {
    size_t in;

    clearerrors();
    if (LIKELY(SSL_read_ex(ssl, buf, len, &in))) {
	flags &= ~(ReadWrites | Partial);
	return (ssize_t)in;
    }
    return fail(s, 0, Op::Read);
}

ssize_t TLSLayer::sendfile(const Socket &s, int fd, off_t *off, size_t len) {
    clearerrors();

    const ossl_ssize_t n = SSL_sendfile(ssl, fd, *off, len, 0);

    if (n < 0)
	return fail(s, (int)n, Op::Write);
    flags &= ~WriteReads;
    *off += n;
    return n;
}

long TLSLayer::send(const Socket &s, const void *buf, ulong len) {
    size_t out;

    clearerrors();
    if (LIKELY(SSL_write_ex(ssl, buf, len, &out))) {
	flags &= ~WriteReads;
	return (long)out;
    }
    return fail(s, 0, Op::Write);
}

// OpenSSL's socket BIO can raise SIGPIPE, but KTLS requires it
bool TLSLayer::setfd(SSL *ssl, int fd) {
    static BIO_METHOD *const meth = [] {
	BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() |
	    BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR, "blister socket");

	if (m) {
	    BIO_meth_set_ctrl(m, sockctrl);
	    BIO_meth_set_read_ex(m, sockread);
	    BIO_meth_set_write_ex(m, sockwrite);
	}
	return biometh = m;
    }();
    BIO *b;

    if (SSL_get_options(ssl) & SSL_OP_ENABLE_KTLS)
	return SSL_set_fd(ssl, fd);
    if (!meth || (b = BIO_new(meth)) == nullptr)
	return false;
    BIO_set_data(b, (void *)(intptr_t)fd);
    BIO_set_init(b, 1);
    SSL_set_bio(ssl, b, b);
    return true;
}

int TLSLayer::sockread(BIO *b, char *buf, size_t len, size_t *done) {
    const ssize_t n = ::recv((int)(intptr_t)BIO_get_data(b), buf, len, 0);

    BIO_clear_retry_flags(b);
    if (n > 0) {
	*done = (size_t)n;
	return 1;
    }
    if (!n)
	BIO_set_flags(b, BIO_FLAGS_IN_EOF);
    else if (BIO_sock_should_retry(-1))
	BIO_set_retry_read(b);
    return 0;
}

int TLSLayer::sockwrite(BIO *b, const char *buf, size_t len, size_t *done) {
    const ssize_t n = ::send((int)(intptr_t)BIO_get_data(b), buf, len,
	MSG_NOSIGNAL);

    BIO_clear_retry_flags(b);
    if (n >= 0) {
	*done = (size_t)n;
	return 1;
    }
    if (BIO_sock_should_retry(-1))
	BIO_set_retry_write(b);
    return 0;
}

/*
 * coalesce small iovecs into one record and write large ones directly. A
 * retry after a block or short count rebuilds the same leading record as
 * SSL_write requires since grouping restarts at the first unsent iovec
 */
ssize_t TLSLayer::gather(const Socket &s, const iovec *iov, int count) {
    char buf[8192];
    ssize_t out = 0, ret = 0;
    ulong used = 0;
    const auto put = [&](const void *p, ulong len) {
	if ((ret = send(s, p, len)) > 0)
	    out += ret;
	return ret > 0 && (ulong)ret == len;
    };

    for (int i = 0; i < count; ++i) {
	const char *p = (const char *)iov[i].iov_base;
	const auto len = (ulong)iov[i].iov_len;

	if (used && used + len > sizeof (buf)) {
	    if (!put(buf, used))
		return out ? out : ret;
	    used = 0;
	}
	// a lone iovec needs no copy
	if (len >= sizeof (buf) || (!used && i == count - 1)) {
	    if (len && !put(p, len))
		return out ? out : ret;
	} else if (len) {
	    memcpy(buf + used, p, len);
	    used += len;
	}
    }
    if (used && !put(buf, used))
	return out ? out : ret;
    return out;
}

/*
 * Client sessions per SSL_CTX, owned by it through ex_data so the new-session
 * callback never outlives its cache and a reload starts empty. Keeps the
 * newest resumable session per host and peer
 */
class DLL_LOCAL SessionCache {
public:
    static bool attach(SSL_CTX *c) {
	auto *sc = new SessionCache;

	if (!SSL_CTX_set_ex_data(c, index(), sc)) {
	    delete sc;
	    return false;
	}
	SSL_CTX_sess_set_new_cb(c, add);
	return true;
    }
    static void resume(SSL *ssl, const string &key) {
	SessionCache *sc = get(SSL_get_SSL_CTX(ssl));

	sc->lock.lock_shared();
	if (auto it = sc->sessions.find(key); it != sc->sessions.end())
	    SSL_set_session(ssl, it->second);
	sc->lock.unlock_shared();
    }

private:
    SessionCache() = default;
    ~SessionCache() { clear(); }

    static int add(SSL *ssl, SSL_SESSION *sess) {
	SessionCache *sc = get(SSL_get_SSL_CTX(ssl));
	const auto *l = static_cast<const TLSLayer *>(SSL_get_app_data(ssl));

	if (l->key.empty() || !SSL_SESSION_is_resumable(sess))
	    return 0;
	sc->lock.lock();
	if (sc->sessions.size() >= MAXSESSIONS &&
	    !sc->sessions.contains(l->key))
	    sc->clear();
	if (auto [it, added] = sc->sessions.try_emplace(l->key, sess); !added) {
	    SSL_SESSION_free(it->second);
	    it->second = sess;
	}
	sc->lock.unlock();
	return 1;
    }
    void clear(void) {
	for (const auto &[_, sess] : sessions)
	    SSL_SESSION_free(sess);
	sessions.clear();
    }
    static SessionCache *get(const SSL_CTX *c) {
	return static_cast<SessionCache *>(SSL_CTX_get_ex_data(c, index()));
    }
    static int index(void) {
	static const int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr,
	    nullptr, [](void *, void *p, CRYPTO_EX_DATA *, int, long, void *) {
	    delete static_cast<SessionCache *>(p);
	});

	return idx;
    }

    // clearing at the cap drops every peer: leave room above 4000 sessions
    static constexpr size_t MAXSESSIONS = 8192;

    RWLock lock;
    unordered_map<string, SSL_SESSION *, strhash, streq> sessions;
};

static SSL_CTX *newctx(const Config &cfg, const tchar *sect, bool server,
    bool verify, tstring &err, tstring &keysrc) {
    ctx_ptr ctx;
    string cafile = confstr(cfg, T("tls.cacertfile"), sect);
    string capath = confstr(cfg, T("tls.cacertpath"), sect);
    string certfile = confstr(cfg, T("tls.certfile"), sect);
    string ciphers = confstr(cfg, T("tls.cipherlist"), sect);
    string crlpath = confstr(cfg, T("tls.crlpath"), sect);
    string groups = confstr(cfg, T("tls.groups"), sect);
    string keyalg = tstringtoastring(cfg.get(T("tls.keyalg"), T("EC"), sect));
    string keyfile = confstr(cfg, T("tls.keyfile"), sect);
    tstring minver = cfg.get(T("tls.proto_min"), T("TLSv1_2"), sect);
    string suites = confstr(cfg, T("tls.ciphersuites"), sect);
    const int ver = protomin(minver);
    const auto fail = [&](const tchar *msg) {
	tstring e = sslerrors();

	err = msg;
	if (!e.empty()) {
	    err += T(": ");
	    err += e;
	}
	return nullptr;
    };

    OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, nullptr);
    sslinit.store(true, memory_order_relaxed);
    ctx.reset(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()));
    if (!ctx)
	return fail(T("cannot create TLS context"));
    if (ver < 0)
	return fail(T("unknown tls.proto_min"));
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_VERSION + ver);
    // KTLS slows small writes, so it is opt-in
    SSL_CTX_set_options(ctx.get(), SSL_OP_ALL | SSL_OP_IGNORE_UNEXPECTED_EOF |
	SSL_OP_NO_RENEGOTIATION | (cfg.get(T("tls.ktls"), false, sect) ?
	SSL_OP_ENABLE_KTLS : 0) | cfg.get(T("tls.options"), (uint64_t)0, sect));
    SSL_CTX_set_mode(ctx.get(), SSL_MODE_ENABLE_PARTIAL_WRITE |
	SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    // fewer recvs: polls check SSL_has_pending for buffered records
    SSL_CTX_set_read_ahead(ctx.get(), 1);
    if (!ciphers.empty() && !SSL_CTX_set_cipher_list(ctx.get(),
	ciphers.c_str()))
	return fail(T("invalid tls.cipherlist"));
    if (!suites.empty() && !SSL_CTX_set_ciphersuites(ctx.get(),
	suites.c_str()))
	return fail(T("invalid tls.ciphersuites"));
    if (!groups.empty() && !SSL_CTX_set1_groups_list(ctx.get(),
	groups.c_str()))
	return fail(T("invalid tls.groups"));
    if (!crlpath.empty()) {
	X509_STORE *store = SSL_CTX_get_cert_store(ctx.get());
	X509_LOOKUP *lookup = X509_STORE_add_lookup(store,
	    X509_LOOKUP_hash_dir());

	if (!lookup || !X509_LOOKUP_add_dir(lookup, crlpath.c_str(),
	    X509_FILETYPE_PEM))
	    return fail(T("cannot load tls.crlpath"));
	X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK |
	    X509_V_FLAG_CRL_CHECK_ALL);
    }
    if (!cafile.empty() || !capath.empty()) {
	if (!SSL_CTX_load_verify_locations(ctx.get(), cafile.empty() ?
	    nullptr : cafile.c_str(), capath.empty() ? nullptr :
	    capath.c_str()))
	    return fail(T("cannot load CA certificates"));
	if (server && !cafile.empty()) {
	    STACK_OF(X509_NAME) *calist = SSL_load_client_CA_file(
		cafile.c_str());

	    if (!calist)
		return fail(T("cannot load tls.cacertfile"));
	    SSL_CTX_set_client_CA_list(ctx.get(), calist);
	}
    } else if (verify && !SSL_CTX_set_default_verify_paths(ctx.get())) {
	return fail(T("cannot load default CA certificates"));
    }
    if (verify) {
	SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    } else {
	// peer certs are reported by info(), never rejected
	SSL_CTX_set_verify(ctx.get(), server && cfg.get(T("tls.request_cert"),
	    false, sect) ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
	    [](int, X509_STORE_CTX *) { return 1; });
    }
    if (server) {
	// clients cache only their newest ticket
	SSL_CTX_set_num_tickets(ctx.get(), 1);
	SSL_CTX_set_session_id_context(ctx.get(), (const uchar *)"blister",
	    7);
    } else {
	SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_CLIENT |
	    SSL_SESS_CACHE_NO_INTERNAL_STORE);
	if (!SessionCache::attach(ctx.get()))
	    return fail(T("cannot create session cache"));
	if (certfile.empty())
	    return ctx.release();
    }
    const string &kpath = keyfile.empty() ? certfile : keyfile;

    if (kpath.empty() && !ranges::contains(ephkeys, keyalg))
	return fail(T("invalid tls.keyalg"));
    key_ptr key(kpath.empty() ? defaultkey(keysrc, cfg.get(T("tls.sshkey"),
	true, sect), keyalg) : readkey(kpath.c_str()));

    if (!key || SSL_CTX_use_PrivateKey(ctx.get(), key.get()) != 1)
	return fail(T("cannot load tls.keyfile"));
    if (!kpath.empty())
	keysrc = achartotstring(kpath);
    if (!certfile.empty()) {
	if (SSL_CTX_use_certificate_chain_file(ctx.get(),
	    certfile.c_str()) != 1)
	    return fail(T("cannot load tls.certfile"));
    } else {
	x509_ptr cert(selfsign(key.get()));

	if (!cert)
	    return fail(T("cannot create self-signed certificate"));
	if (SSL_CTX_use_certificate(ctx.get(), cert.get()) != 1)
	    return fail(T("cannot use self-signed certificate"));
    }
    if (SSL_CTX_check_private_key(ctx.get()) != 1)
	return fail(T("TLS certificate and key mismatch"));
    return ctx.release();
}

TLSContext::Info TLSContext::info(const Socket &s) {
    char buf[256];
    Info i;

    if (!s.layer())
	return i;

    const SSL *ssl = static_cast<const TLSLayer *>(s.layer())->ssl;
    const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
    const char *g = SSL_get0_group_name((SSL *)ssl);
    X509 *cert = SSL_get1_peer_certificate(ssl);
    long vr = SSL_get_verify_result(ssl);

    i.version = achartotstring(SSL_get_version(ssl));
    if (c) {
	i.bits = SSL_CIPHER_get_bits(c, nullptr);
	i.cipher = achartotstring(SSL_CIPHER_get_name(c));
    }
    if (g)
	i.group = achartotstring(g);
    // SSL_VERIFY_NONE still records a verify result
    if (!(SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER)) {
	i.verify = T("NOT");
    } else if (vr != X509_V_OK) {
	i.verify = T("FAIL");
	i.verifyerr = achartotstring(X509_verify_cert_error_string(vr));
    } else {
	i.verify = cert ? T("OK") : T("NO");
    }
    if (cert) {
	const X509_NAME *subj = X509_get_subject_name(cert);

	i.subject = achartotstring(X509_NAME_oneline(subj, buf, sizeof (buf)));
	i.issuer = achartotstring(X509_NAME_oneline(X509_get_issuer_name(
	    cert), buf, sizeof (buf)));
	if (X509_NAME_get_text_by_NID(subj, NID_commonName, buf,
	    sizeof (buf)) >= 0)
	    i.cn = achartotstring(buf);
	X509_free(cert);
    }
    return i;
}

bool TLSContext::layer(Socket &s, const tchar *host) const {
    string key;
    TLSLayer *l;
    Sockaddr sa;
    SSL *ssl = nullptr;
    const auto fail = [&] {
	SSL_free(ssl);
	ERR_clear_error();
	s.err(EPROTO);
	return false;
    };

    if (!host)
	host = T("");
    if (!srv && s.peername(sa)) {
	key = tchartoachar(host);
	key += '/';
	key += tstringtoastring(sa.str());
    }
    lock.lock_shared();
    if (SSL_CTX *c = ctx.load(memory_order_relaxed); c)
	ssl = SSL_new(c);
    lock.unlock_shared();
    if (!ssl || !TLSLayer::setfd(ssl, (int)s.fd()))
	return fail();
    if (!key.empty())
	SessionCache::resume(ssl, key);
    if (srv) {
	SSL_set_accept_state(ssl);
    } else {
	// from the context so a failed init() can't change it
	const bool verify = SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER;

	SSL_set_connect_state(ssl);
	if (*host) {
	    // RFC 6066 bars IP literals from SNI; SSL_set1_host matches them
	    if (Sockaddr ip; !ip.ip(host))
		SSL_set_tlsext_host_name(ssl, tchartoachar(host));
	    // no "f*.example.com" or CN fallback for certs without a SAN
	    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
		X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
	    if (verify && !SSL_set1_host(ssl, tchartoachar(host)))
		return fail();
	} else if (verify && (key.empty() || !X509_VERIFY_PARAM_set1_ip_asc(
	    SSL_get0_param(ssl), tstringtoachar(sa.ip())))) {
	    return fail();		// no name so cert must list the peer IP
	}
    }
    l = new TLSLayer(ssl);
    l->key = std::move(key);
    SSL_set_app_data(ssl, l);
    s.layer(l);
    return true;
}
#endif

TLSContext::~TLSContext() {
    ctxfree(ctx.load(memory_order_relaxed));
}

bool TLSContext::init(const Config &cfg, const tchar *sect, tstring &err) {
    decltype(ctx.load()) c = nullptr, old;
    tstring keysrc;
    const bool verify = !srv && cfg.get(T("tls.verify"), true, sect);

    err.clear();
    if (!srv || cfg.get(T("tls.enable"), false, sect)) {
	if ((c = newctx(cfg, sect, srv, verify, err, keysrc)) == nullptr)
	    return false;
	if (srv)
	    dlogi(Log::mod(sect ? sect : T("tls")), Log::cmd(T("tls")),
		Log::kv(T("key"), keysrc));
    }
    // live layers hold their own context reference
    lock.lock();
    old = ctx.exchange(c, memory_order_relaxed);
    lock.unlock();
    ctxfree(old);
    return true;
}
#endif

// freed at exit: statics built before the first call can't use it in dtors
TLSContext &TLSContext::client(void) {
    static TLSContext tc(false);
    [[maybe_unused]] static const bool ready = [] {
	Config cfg;
	tstring err;

	return tc.init(cfg, nullptr, err);
    }();

    return tc;
}

TLSContext HTTPTLSServer::tlsctx;

void HTTPTLSServer::shake(void) {
    int ret;
    static constexpr ulong HANDSHAKE_TIMEOUT = 30UL * 1000;

    if (error() || (ret = handshake(shake, HANDSHAKE_TIMEOUT)) < 0) {
	dlogd(Log::mod(section()), Log::cmd(T("handshake")), Log::error(
	    msg == DispatchTimeout ? tstring(T("timeout")) : errstr()));
	disconnect();
    } else if (ret > 0) {
	HTTPServerSocket::start();
    }
}

bool HTTPTLSServer::check(const Sockaddr &addr, uint msec, tstring &err) {
    static TLSContext ctx(false);
    HTTPTLSClient hc(ctx);
    bool tls = tlsctx.enabled();

    if (tls) {
	// a server checking itself skips verifying its own certificate
	static const bool ready = [] {
	    Config cfg;
	    tstring e;

	    cfg.set(T("tls.verify"), false);
	    return ctx.init(cfg, nullptr, e);
	}();

	if (!ready) {
	    err = T("TLS client unavailable");
	    return false;
	}
    }
    hc.tls(tls);
    // the TLS handshake in connect() uses the I/O timeouts too
    hc.timeout(msec, msec);
    if (!hc.connect(addr, false, msec)) {
	err = T("cannot connect to status port");
	return false;
    }
    if (!hc.get(T("/check")) || !hc.size()) {
	err = T("cannot GET status");
	return false;
    }
    if (strcmp(hc.data(), "OK")) {
	err = achartotstring(hc.data());
	return false;
    }
    return true;
}

void HTTPTLSServer::starttls(void) {
    if (tlsctx.layer(*this))
	shake();
    else
	disconnect();
}

bool HTTPTLSClient::starttls(void) {
    if (!tctx)
	tctx = &TLSContext::client();
    if (!tctx->handshake(sock, addr)) {
	sockerr = sock.err() ? sock.err() : EPROTO;
	return false;
    }
    // drop plaintext read ahead of the handshake
    setup();
    return true;
}

template<class B>
bool SMTPTLSClientT<B>::greet(bool lmtp, const tchar *domain) {
    if (!(lmtp ? B::lhlo(domain) : B::ehlo(domain)))
	return false;
    if (!upgrading() || secure())
	return true;
    if (!this->exts_find(T("STARTTLS"))) {
	this->sts = T("000 STARTTLS not offered");
	this->sock.close();
	return false;
    }
    return starttls() && (lmtp ? B::lhlo(domain) : B::ehlo(domain));
}

template<class B>
bool SMTPTLSClientT<B>::starttls(void) {
    if (!this->cmd(T("STARTTLS"), nullptr, 220))
	return false;
    this->dropinput();	// plaintext read ahead of the handshake
    if (!tctx->handshake(this->sock, this->peer)) {
	this->sts = T("000 TLS handshake failed: ") + this->sock.errstr();
	this->sock.close();
	return false;
    }
    this->exts.erase();
    this->ext_8bitmime = this->ext_chunking = this->ext_smtputf8 = false;
    return true;
}

template class BLISTERTLS SMTPTLSClientT<AsyncSMTPClient>;
template class BLISTERTLS SMTPTLSClientT<SMTPClient>;

#ifdef _WIN32	// emit and export the vftable: member templates don't
template SMTPTLSClientT<SMTPClient>::SMTPTLSClientT();
template SMTPTLSClientT<AsyncSMTPClient>::SMTPTLSClientT(Dispatcher &,
    TLSContext &);
#endif
