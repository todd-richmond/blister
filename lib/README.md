# Blister library

Link `libblister`; add `libblistertls` for TLS or MPHTTP (SChannel on Windows, OpenSSL 3.5+ elsewhere). Explicit TLS fails if unavailable.

## I/O

- [Dispatch.h](Dispatch.h)
  - `Dispatcher` runs callbacks; `Dispatcher::stop()` requests shutdown in callbacks and waits externally.
  - `DispatchObj` is the callback base (`call()` runs it on the calling thread when it and its group are idle, else readies it).
  - `DispatchCallback` holds the object and callback that async work readies when done.
  - `DispatchTimer` adds deadlines.
  - `DispatchSocket` registers sockets (remove with `erase()`); `DispatchIOSocket` waits for readiness.
  - `DispatchClientSocket` connects; `DispatchServerSocket` serves peers; `DispatchListenSocket` accepts; `SimpleDispatchListenSocket` constructs handlers.
  - `AsyncCondvar` and `AsyncCondvar::Waiter` wait via callbacks.
- [Socket.h](Socket.h)
  - `Socket` shares a descriptor via `Socket::SocketBuf`; `SocketLayer` transforms I/O; layered `sendmsg()` accepts only iovecs.
  - `Sockaddr` holds endpoints: `[IPv6]:port`, trusted `requestedhost()` for pre-resolved TLS names; `SockaddrList` holds lists.
  - `CIDR` matches networks; `SocketSet` polls sockets; `isockstream`, `osockstream`, and `sockstream` adapt socket I/O.
  - Use `Socket::fd()` and explicit `Sockaddr` pointer casts for native APIs. Remove stale Unix socket paths yourself.
- [Resolver.h](Resolver.h): async caching DNS over UDP/TCP with EDNS0
  - `Resolver::Request` queries; `ResolverResponse` iterates records.
  - `Resolver::Addr` returns RFC 6724 ordered `addresses()` from IP literals, hosts, `localhost`, own hostname, then A/AAAA over the search list.
  - `Resolver::MX` returns preference-ordered `hosts()`; `Resolver::Name` returns `name()` from hosts or PTR.
  - Config `dns.resolver.<name>.*` is listed in the class comment; defaults come from `resolvconf` (Unix `/etc/resolv.conf`, Windows adapters), then `LOCALDOMAIN` and `RES_OPTIONS`; `127.0.0.1` is skipped unless it is the only server.
  - SERVFAIL, NOTIMP and REFUSED replies retry an untried server (glibc); `use-vc` applies to every `Request`.
  - `metrics()` adds CoreDNS-style `dns_cache_*` and `dns_forward_*` families; `dtiming` records `dns::query(<ip>)` and `dns::cache(<ip>)`.
  - IDN needs libidn2 (Windows `IdnToAscii`); otherwise only ASCII domains resolve.
- [Streams.h](Streams.h): `faststreambuf` buffers device I/O; `bufferstream` builds strings; `memstream` reads memory; `nullstream` discards output.

## HTTP, mail, and TLS

- [HTTPClient.h](HTTPClient.h)
  - `URL` parses URLs (`user()`/`pass()` from userinfo) and percent-encodes (`escape(str, safe)`) or decodes them; `HTTPResponse::responses()` borrows headers until the next request or reset; `HTTPHeaders` and `HTTPParser` are internal.
  - `HTTPClient` blocks, sending any method with `send` (keep-alive by default; `connect(URL)` takes Host and TLS from the URL, `EPROTONOSUPPORT` for https without TLS); `AsyncHTTPClient` pipelines idempotent requests and `abort(request)` fails a queued or written one with `ETIMEDOUT`; `AsyncHTTPClient::Request` holds an async request and response, with `get`/`head`/`del`/`options`/`post`/`put`/`patch` wrappers over `send`.
  - `Resolver` and `URL` constructors resolve the host on every connect (IDN hosts as A-labels).
  - `proxy(HTTPProxy::make(url, user, pass))` on any client dials an `http://` forward proxy for later connects (null clears; unix sockets and shared fds are never proxied): plain http requests use absolute form with Basic `Proxy-Authorization`; TLS clients CONNECT first (407 fails the connect with `EACCES`, other non-2xx with `ECONNREFUSED`; `status()` has the reply). `addr`, metrics and SNI stay the origin's.
  - `timing(id)` sets the `dtiming` key suffix for `http::connect(<id>)`, `http::<verb>(<id>)` and zero-length `http::retry(<id>)` counts; keys have no `(<id>)` when unset.
  - `metrics(w)` writes `http_client_requests_total{code|error_type}`, `http_client_request_duration_seconds`, and `http_client_{request,response}_body_size_bytes`, labeled `server_address` and `server_port`; `stats(s)` sends a client's requests to a shared `PrometheusHTTPStats` instead. Blocking clients reset local metrics when their endpoint labels change. Request bytes count reported write progress (flushed chunks for streaming uploads).
- [ClientPool.h](ClientPool.h)
  - `ClientPool` spreads requests over weighted servers (smooth weighted round-robin) with failure backoff; `refresh()` reads `servers` (`host:port[*weight],...` or `unix:path[*weight]`, weight > 0, split over a name's addresses), `pathprefix`, `minconnections`, `maxconnections`, `connecttimeout`, `idletimeout`, `iotimeout`, `tls.enable` (`C::tls(bool)` on new clients) and `proxy.url` with `proxy.user`/`proxy.pass` (`C::proxy()`; empty clears, an invalid url keeps the old proxy and fails `refresh()`); clients get `C::timing(section)`.
  - `HTTPClientPool<C>` leases blocking clients (`HTTPClient`/`HTTPTLSClient`) per `Request`; `AsyncHTTPClientPool<C>` grows `AsyncHTTPClient`/`AsyncHTTPTLSClient` connections per server. Both `Request`s have verb wrappers over `send`, `address()`, and retry replayable requests on another server after socket errors and 408/502/503/504 (not EINVAL, EFBIG or EOVERFLOW); the blocking pool keeps up to `minconnections` idle clients per server for `idletimeout` msec (0 never expires), its `Request` leases a client until `release()` or the next request and, with `maxconnections`, waits for a client (`http::wait(<section>)`).
  - `ClientPool::metrics(w)` writes per-server `http_client_*` series labeled `pool`, `server_address`, and `server_port`, plus `http_client_open_connections{state}`, `http_client_active_requests`, and `http_client_retries_total`.
- [HTTPServer.h](HTTPServer.h)
  - `HTTPServerSocket` serves HTTP and `http.docroot` (default `${installdir}/htdocs`); files over 64KB stream with `sendfile()` (Linux, plain or `tls.ktls`) else a read loop; request headers must arrive within 4x the read timeout.
  - `metrics()` writes `http_server_accepted_connections_total`, `http_server_open_connections`, the `http_server_*` request families, and `process_*`.
  - Scrapes support `timing=N`, `name[]=`, and `prometheus.label.*`.
- [Prometheus.h](Prometheus.h)
  - `PrometheusWriter` formats `/metrics` and drops a family reused with another type; `process()` writes standard `process_*` CPU, memory, start time and descriptor metrics; `stateset()` takes labels; `PrometheusMetrics` tracks series, and `series()` returns a permanent handle; `PrometheusFamily`, `PrometheusStr`, `PrometheusLabel`, and `PrometheusLabels` describe them.
  - Registries `cntrstats` (fractional adds allowed), `gaugestats` (double values), `gdstats`, `sumstats`, and `tdstats`; distributions default to unit `seconds` and `DurationBounds`, `add`/`remove` take numbers or `chrono` durations (as seconds), and `record(start)` observes elapsed seconds.
  - `PrometheusHTTPStats` counts requests by status class, a duration histogram, and body bytes for servers and clients.
- [MPHTTPServer.h](MPHTTPServer.h)
  - `MPHTTPDaemon` supervises workers; `MPHTTPDispatcher` dispatches; `MPHTTPSocket` handles requests; `MPHTTPListenSocket` accepts; `SimpleMPHTTPListenSocket` constructs handlers.
  - `worker.maxrequests` controls recycling; `worker.acceptmany` is startup-only.
  - `ShMemHTTPSocket` accepts file/shared-memory POSTs from local peers only (403 otherwise, or everywhere when `http.shm` is false, default true); proxies must strip these headers from untrusted requests.
  - `watch.checkwait` (default 10s) bounds the watcher's `/check` probe.
- [SMTPClient.h](SMTPClient.h)
  - `RFC821Addr` parses envelope addresses; `RFC822Addr` parses header addresses.
  - `SMTPClient` sends SMTP/LMTP mail.
  - `AsyncSMTPClient` holds MAIL, RCPT and the message until an async `rcpt` or `enddata` sends them: one batch after `pipeline()`, else a command per reply (the message after its 354). Data passed to `data()` is sent from the caller's buffer, which must stay valid until the `enddata` callback.
  - Async `vrfy` checks recipients without a transaction; `ehlo`/`helo`/`lhlo`, `auth`, `xclient`, `cmd`, `rset` and `quit` also take a callback.
  - With a `Resolver`, `connect` resolves a host and `mx` fails over across exchangers (RFC 5321); an exchanger list skips the lookup.
- [TLSSocket.h](TLSSocket.h)
  - `TLSContext` attaches TLS; `TLSContext::Info` has session details. Clients verify by default (`tls.verify`); `tls.ktls` enables kernel TLS (server `sendfile()` of large files); `tls.sshkey=false` self-signs an ephemeral key instead of `~/.ssh/id_*`; `tls.keyalg` picks it (`EC` default, `ED25519`, `ED448`, `ML-DSA-44/65/87`; ML-DSA needs peers that verify it).
  - OpenSSL connections opened with 128 or more TLS connections already active in the process release idle record buffers. Others retain them (about 32 KiB each). The choice lasts for the connection.
  - `HTTPTLSServer`, `HTTPTLSClient`, and `AsyncHTTPTLSClient` add HTTPS; TLS defaults on for https URLs and ports 443 and 8443. HTTP clients load the default TLS context on first TLS use; call `TLSContext::client()` at startup to preload it.
  - `SMTPTLSClientT` backs `SMTPTLSClient` and `AsyncSMTPTLSClient` (trailing `TLSContext &`). Port 465 defaults to implicit TLS and 587 to STARTTLS; set `tls()` or `starttls(bool)`. Async handshakes and STARTTLS don't block.

## Threads and utilities

- [Thread.h](Thread.h)
  - `Thread` manages native threads; `ThreadGroup` coordinates and must outlive attached threads.
  - `ThreadLocal` stores values; `ThreadLocalClass` owns per-thread objects.
  - `DLLibrary` loads libraries; `Processor` gets and sets the calling thread's CPU affinity mask (first 64 CPUs); `RefCount` tracks references.
  - `SpinLock`, `SpinRWLock`, `TicketLock`, and `UnfairLock` are spin, read/write, FIFO, and unfair locks; `FastLockerTemplate`, `FastUnlockerTemplate`, and `LockerTemplate` scope them; `Condvar` waits on a mutex.
  - `TimedSemaphore`, `CountedSemaphore`, `LifoSemaphore`, and `SharedSemaphore` add millisecond waits, waiter counts, LIFO wakeups, and cross-process waits.
  - `Event` and `Process` wrap Windows events and processes.
- [Service.h](Service.h): `Service` controls service lifecycle; `Service::Timer` handles POSIX service timeouts; `Daemon` watches `worker.count` workers; `ServiceData` exposes Windows performance counters.
- [Config.h](Config.h)
  - `Config` parses and expands settings; `ConfigFile` reads and writes configuration files.
  - `readunscoped()` retains literal keys, including `*.` prefixes, for rewrites.
  - In-place saves preserve Unix permissions; Windows replacements inherit default permissions.
- [Log.h](Log.h)
  - `Log` rolls process-safe logs; `Log::Escalator` adjusts repeated-message severity; `Log::KV` represents fields.
  - Pruning matches the log basename with a numbered or numeric timestamp suffix; keep other files out of that namespace.
- [Timing.h](Timing.h)
  - `Timing` collects keyed durations (`Timing::Row` snapshots); CSV totals and averages are in microseconds.
  - Cleared keys keep their storage until destruction; use a bounded set of keys.
  - `TimingEntry` times scopes; `TimingFrame` tracks nested calls.
- [TimeAverage.h](TimeAverage.h): `TimeAverage` tracks rolling averages (`TimeAverage::Averages`); callers serialize access.
- [LRUCache.h](LRUCache.h): `LRUCache` evicts by age, size, or count; `LRUCacheEntry` holds hashed keys and exposes `value()` and `size()`.
- [ResourcePool.h](ResourcePool.h): `ResourcePool` blocks for resources; `AsyncResourcePool` uses `AsyncResourcePool::Waiter` callbacks.
- [stdapi.h](stdapi.h)
  - Portability helpers; `nocopy` disables copying; `pidstat` reports process usage.
  - Intrusive `ObjectList`/`SizedObjectList` with `ObjectList::Node`, `ObjectListNode`, and `ObjectListSize`.
  - Hashed `basic_strkey`/`strlit`; comparators `streq`, `strieq`, `strless`, `striless`; hash functors `strhash`, `strihash`, `striasciihash`, `ptrhash`, `llonghash`, `ullonghash`.
  - Windows record locks are mandatory; on synchronous Windows descriptors, serialize `pread()`/`pwrite()` with cursor-based I/O.
