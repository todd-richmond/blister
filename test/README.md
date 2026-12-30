# test/

Sample, unit and load-test programs for `lib/`.

## ctest

- A non-zero exit fails a test. Network programs also exit non-zero when they can't run: a failed start, listen, connect or TLS setup, or any failed operation.
- Network programs link `libblistertls`; their TLS options fail when it was built without TLS.
- `DNSTestUnit` — `dnstest -u`; `DNSTestUDP`, `DNSTestTCP`, `DNSTestEDNS` — 50000 loops; `DNSTestIDN` when idn2 is available.
- `EchoTest` — 500000 loops; `HTTPTest`, `HTTPTestFast` (`-f`) — 200000 loops; `EchoTestTLS`, `HTTPTestTLS`, `HTTPTestTLSFast` — 100000 `-ssl` loops when built with TLS.
- `HTTPTestUnit` — `httptest -u`.
- `SMTPSinkUnit`, `SMTPSinkUnitBlocking` — `smtpsink -u` and `-b -u`.
- `StdapiTestBuild`, `StdapiTest` — `stdapitest` build and run.

## Programs

- `cfg` — `Config` from the shell
  - Looks up, checks, updates or erases keys; rewrites flatten `#include` files.
  - `-p prefix -u` edits `prefix.key` without filtering out other keys.
- `daemonize` — `Daemon`: wraps a child as a watched, auto-restarting daemon
  - `start [--check seconds] [--maxmem kb] [--name str] cmd ...`; `continue|exit|pause|refresh|status|stop` control it.
  - `--` separates wrapper options from the child command.
  - `--maxmem` checks the child at `--check` intervals (PSS on Linux); `--check 0` disables polling.
- `dlog` — `Log`: rollover, multi-process writes, syslog and mail
  - `-o` ends the optional arguments of the preceding option.
- `dnstest` — `Resolver` against a loopback nameserver
  - `echotest`-style load: `-s`/`-c`/`-h`, `-l` loops, `-m udp|tcp`, `-n` answer records, `-r` record type, `-edns` size (0 disables), `-idn` non-ASCII names.
  - `-u` unit tests: domain normalization, packet parsing, caching, metrics, TTLs, dropped, bad and truncated replies, EDNS, IDs, 0x20 case, serve-stale, hosts and resolv.conf reload, corrupt replies, `Resolver::Addr`, `Resolver::MX` and `Resolver::Name`.
- `dtiming` — `Timing`: pretty-prints timing data; `-c 0` prints CSV.
- `echotest` — `Dispatcher`: canonical reactor client and server
  - `-s`/`-c` server or client only, `-h host[:port]`, `-l` loops, `-ssl` TLS.
- `httpload` — `HTTPClient`: scriptable multithreaded HTTP load generator; accepts `https://` URLs.
- `httptest` — `HTTPServer` with `AsyncHTTPClient` or `HTTPClient` (`-b`)
  - POST echo stress test with the `echotest` CLI; `-ssl` uses HTTPS.
  - `-f` uses dedicated async connections with same-group callbacks instead
    of the default async pool. `-b` uses the blocking pool.
  - `-u` checks `Resolver`/`URL` host resolution on connect (IDN, https).
  - `-m uhttpd` tests the prefork server (Unix); see `MPHTTPTest` above.
- `smtpload` — `SMTPClient`: scriptable multithreaded SMTP load generator
  - Script commands include `connect [tls]` (SMTPS), `ehlo`, `lhlo`, `starttls`, `auth`, `xclient`, `from`, `rcpt`, `vrfy`, `data`, `attach`, `mime`, `end`, `rset` and `quit`.
  - `-d` disables BDAT (`chunking(false)`); `-p` pipelines each transaction.
- `smtpsink` — `Dispatcher`: SMTP/LMTP server that discards mail
  - Offers PIPELINING, CHUNKING, AUTH, XCLIENT and, when built with TLS, STARTTLS with a self-signed cert.
  - `-p port`, `-t threads`, `-s` stat interval in seconds, `-d` no CHUNKING, `-v` adds the message length and hash to final replies.
  - `-u` unit tests `AsyncSMTPTLSClient` (`-b`: `SMTPTLSClient`): `Resolver` connect and MX failover, async EHLO/HELO/LHLO, AUTH, XCLIENT, VRFY, RSET and QUIT, pipelined and per-reply transactions with DATA/BDAT, LMTP, STARTTLS and implicit TLS.
- `stdapitest` — `stdapi.h` hash and string functors, `CIDR`, `Config`, `Log`, `LRUCache`, `Prometheus`, `ResourcePool`, `RFC821Addr`, `RFC822Addr`, `Timing`
  - `-b|-r [file]` prints the bernstein or rapid hash of a file or stdin.
- `uhttpd` — `HTTPServer`: minimal static-file server for `htdocs/`
  - `./uhttpd [-p port] [-s]` runs in the console (default port 8080; `-p` overrides `httpd.http.host`).
  - `-s` serves HTTPS with a self-signed cert, or set `httpd.http.tls.*` keys.
  - On Unix it is an `MPHTTPServer`: `httpd.worker.count` > 1 forks prefork workers; it adds `/check`, `/metrics`, `/timing`, `/version`, `GET /pid` and POST replies with the body size and checksum.
  - Local clients can send file or shared-memory POST headers unless `http.shm` is false.
- `httptest -m uhttpd` — `MPHTTPTest` (Unix): 2 prefork workers recycle after `worker.maxrequests`, `X-File` POST works, and `http.shm = false` returns 403.
- `uvechotest` — libuv echo with the `echotest` CLI for comparison; built only if libuv is found.
