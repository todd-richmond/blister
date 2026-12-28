# lib/ notes

## Portability constraints
- No embedded NULs in `tchar *`/`tstring`/`tstring_view`; binary I/O uses explicit lengths.
- Shared lib on glibc 2.28: no `gettid()`, `pthread_clockjoin_np()`, `thread_local` destructors or large `thread_local`s (static TLS eats small thread stacks).
- `Thread::current()` for managed-thread identity (`THREAD_ID()` can be a syscall). Keep `movehigh()` where stdio needs low fds; not needed on Linux after `accept4(..., SOCK_CLOEXEC)`.
- Windows `iovec` is `WSABUF` (length first): assign fields by name. Cast vector counts to `decltype(msgh.msg_iovlen)` on POSIX.

## Lifecycle and I/O
- Dispatcher: `olock` guards flags/ready groups; `tlock` guards timers/poll arming. Take `slock` before `olock`. Keep the shutdown/ready recheck after waiter registration (earlier wakes can drop).
- Epoll: persistent edge-triggered registrations; keep cached interest/drain fast paths; `EPOLLEXCLUSIVE` accept loops drain the backlog. Deferred reclamation covers `erase()` vs an already-returned event batch only, not direct destruction or concurrent close/reopen.
- `Socket` copies share `SocketBuf`; `close()` closes the fd for all aliases. Assign `SOCK_INVALID` to detach.
- TLS identity: `Sockaddr::requestedhost()` else peer IP, never display/reverse name. Endpoint equality omits it: check separately on reuse. OpenSSL conns retain `SSL_CTX`; callback state lives with it.
- EINTR retries with a deadline: capture start/deadline before blocking; skip clocks for zero/infinite waits; no reread after success or final timeout.
- HTTP auto-retry never replays non-idempotent requests after known or uncertain write progress (a TLS write can send without reporting bytes).
- `AsyncHTTPClient::abort(r)` goes through the intake and matches `Request::gen` (late abort can't hit the next send); a written request's connection drops (`down(ECONNABORTED, Resend)`), its `resend()` skipped.
- `AsyncHTTPClient` completions found by socket I/O `call()` a caller outside the socket's group (inline when it and its group are idle, else queued) and, like grouped callers, resubmit without the intake (`incaller`/`inthread`). Completions inside `submit()` or the intake are always queued: a callback never runs inside its own `submit()`.
- Async SMTP: transaction in `bstrm` (`Expect::end` offsets, `released` sent); pipelined only the DATA message, `serial` (no PIPELINING) every command. `release()` sends the next reply's bytes, gating the message on its 354. Caller `data()` pointers go in `heldv` (at `bstrm` offset `pos`, sent by `stuffout()` via `sstrm` so `drain()` writev's them uncopied); temporaries use `stuff()` without `keep`. LMTP end replies expand in `tally()`. Parse incrementally: never block on the dispatcher or require the whole reply batch in the stream buffer.
- Pools: `ClientPool::srvs` holds only active servers; a bad `servers` entry keeps the unlisted ones. Requests keep a dropped `Server` alive via `shared_ptr`; its destructor deletes idle sync clients or `release()`s async ones (self-delete once idle; a released client's `Intake` is `detach()`ed, so a dispatcher stopped first deletes the client). `pick()` and client creation run under `lck`.
- Server reply iovecs borrow buffers until send completion. Keep mapped POST data alive through completion/destruction; `bufferstream::view()` for length-delimited output.

## String literal fast paths (`stdapi.h`)
- `strkey`/`strikey`: const array → consteval length/hash; runtime → hash 0, hashed on lookup. `basic_strkey<char, true>` for narrow HTTP headers in the root.
- `strlit`: literals only, for APIs retaining the pointer or trusting content (`TimingEntry`, `SMTPClient::cmd`). `consteval` rejects `tbl[i]` and non-static local const arrays: pass `+tbl[i]` for runtime data.
- Non-template `f(const T *)` beats `template<size_t N> f(const T (&)[N])`: use `template<cstr_ptr P> f(P &&)` for the pointer path.
- `const T &` loses array element const in deduction: use `T &&` with `const_array`/`cstr_ptr` to keep mutable buffers on the runtime path.
- Log `wraparg` normalizes literal/pointer/buffer/scalar args to share `_log` instantiations; no per-literal templates in the runtime sink.
- Keep `charhash`/`string*hash` `__forceinline`; `rapid_hash`/`bernstein_hash` inline constant data only, not at `-Os`. Case-insensitive wide hashing uses Unicode folding; non-ASCII wide literal keys hash at runtime.
- A requires-clause isn't complete-class context: forward-declare nested types used there.

## Verification
- TU command: `jq -r '.[] | select(.file | endswith("/lib/X.cpp")) | .command' compile_commands.json`. For one-off compile/asm drop PCH/LTO flags, include `stdapi.h` first, `-U_FORTIFY_SOURCE` at `-O0`. If Clang picks an older libstdc++ here, point it at the configured GCC toolchain.
- Asm: compile a realistic TU with `extern "C"` probes at `-O0/-O2/-Os`; inspect calls/loads/branches, don't infer speedups from syntax.
- Scratch probes link `lib/libblister.a` with `-pthread -ldl` (`-lrt` if needed); headers and binaries from the same build revision. One instrumented TU isn't a sanitizer build.
- String changes: assert compile-time hashes equal runtime `stringhash`/`stringihash` on equivalent data.
