# CLAUDE.md

Blister: cross-platform C++ async I/O lib. API index `lib/README.md`; test CLIs `test/README.md`.

## Build and test
- In-source CMake build: `make -j4 && ctest --output-on-failure`.
- Strict C++23/C23: `-Werror -Wshadow` (incl. stdapi names like `next`) `-Wsign-conversion`; C++ `-fno-exceptions -fno-rtti`.
- `build/build` distcleans then configures: only for build-config changes; clean-build when switching PGO modes. Also writes clang db to `.cache/clang` (editor clang-tidy only); `compile_commands.json` is GCC's.
- Scratch builds: `cmake -S . -B "$TMPDIR/<build>"` (bare `cmake <repo>` picks up the in-source cache). Separate ones for `-DCHECK_TSAN=thread` and `-DCHECK_TSAN=address,undefined`. No static analysis unless asked.
- Intermittent `.gch: Permission denied`/jobserver errors: rerun `make -j4`.
- Exact compiler/flags/OpenSSL paths: `compile_commands.json`, `CMakeCache.txt`. OpenSSL ≥3.5 optional on Unix. Windows 11+ uses SChannel; can't verify natively from Linux.

## Simplicity
Prefer the simplest complete implementation. Avoid:
- unnecessary abstractions or indirection
- speculative extensibility not required by current requirements
- helpers or wrappers that add complexity without improving clarity
- comments that restate obvious code
- redundant defensive code for states excluded by established invariants
- unrelated refactoring or scope expansion
- unnecessary caching or premature optimization

Prefer:
- reusing stdapi helpers/concepts (`strview`, `strkey`/`strlit`, `const_array`/`cstr_ptr`, `string*` functors); merge duplicate types, don't add parallel ones
- one parameter type with implicit conversions over per-type overload sets
- trusting code-controlled input (literals, internally built commands); validate only caller/external data

## Performance
- Hot paths matter: verify with asm probes at -O0/-O2/-Os (see `lib/CLAUDE.md`), not assumptions.
- Prefer compile-time guarantees (consteval) over optimizer heuristics.
- String literals: no runtime strlen/hash/escape.
- Avoid copies/temporaries (`string_view` over `std::string`); one hash per insert (`try_emplace`).
- Inline only constant-data paths; don't bloat runtime callers. `LIKELY`/`UNLIKELY`; `__forceinline` for tiny hot wrappers.
- No HW perf counters: A/B by client or server CPU time, server in a separate process.

## Source layout
- Update the terse `lib/README.md` entry when public API or config keys change.
- `stdapi.h` is the PCH and portability base. `T()`/`tstring` for root text supporting `_UNICODE`; protocol bytes stay narrow. Windows POSIX shims: `lib/Windows.cpp`.
- `Dispatcher` is in `lib/Dispatch.cpp`; end-to-end example `test/EchoTest.cpp`.
- Source-list changes: update CMake, Autotools, Visual Studio projects, `build/Blister.xcodeproj`.

## Conventions
- Full C++23 (concepts, ranges, `to_chars`, `format_to`); never add fallbacks.
- Public API marked `BLISTER`; internal helpers are not.
- `lib/`: no exceptions/RTTI (`throw`/`try`/`dynamic_cast`).
- Tabs (width 8), 80-col soft limit. Wrapped lines +4 cols; short functions, early returns.
- Declarations at block top, blank line, then code. `f(void)`, `sizeof (x)`, `operator ()`, `T *p`.
- Members sorted alphabetically per access section; no `[[nodiscard]]` on getters.
- Class helpers: private static members, not file-static functions.
- Keep stdapi.h utility overload families complete; don't prune unused ones.
- Comments: default none. Only a non-obvious why/constraint/gotcha the code can't show; delete if names already say it.
  - Never: restate code, describe what a function/member does when its name says it, narrate changes/history, list parameters, section banners.
  - One short line; 2 `//` lines max above a block; prefer trailing `//` if it fits 80 cols.
  - Multi-line `/* * */` only for class docs, a few lines.
  - Before finishing, reread and cut/shorten every comment you added.
  - Lint suppressions: trailing `// NOLINT(...)`; `NOLINTNEXTLINE` only if trailing exceeds 80 cols.

## Replies
Output only what the reviewer needs; iteration replies short.
- Lead with the result: what changed and where (file/symbol), plus decisions or open questions.
- Testing: one terse line (command, pass/fail count). Show only failing output.
- Don't restate the request, narrate exploration, recap diffs, or explain obvious changes.
- Mention deviations, risks, skipped steps, untested paths; omit the rest.
- No summary section, headers, or tables for small changes. Don't repeat an earlier message.

## Working in this repo
- Search sources only; skip generated CMake, PCH, cache, `Testing/`, backup dirs. `rg` or offset reads for `lib/` files over 24 KB.
- Scratch files in `$TMPDIR` (fallback `/tmp/claude-$UID`); avoid names shadowing system tools (`.` in PATH).
- HTTP: `test/uhttpd` + `curl` (static files, metrics, MPHTTP); `test/httptest` (plain/TLS POST). SMTP: `test/smtpsink` + `test/smtpload`; scripted local peer for reply fragmentation/EOF.
- Local network probes: start server and client in the same sandbox command; for port 0 connect to `sockname()`. Bound with `timeout`, not `pkill -f`.
- Don't run downloaded package code (pip, toolchains); verify output by hand.
- Don't `git stash -- <path>` with staged changes.
