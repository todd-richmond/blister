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
#include <atomic>
#include <chrono>
#include <deque>
#include <iomanip>
#include <fstream>
#include <map>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <vector>
#include "Config.h"
#include "Log.h"
#include "LRUCache.h"
#include "Prometheus.h"
#include "ResourcePool.h"
#include "SMTPClient.h"
#include "Streams.h"
#include "Thread.h"
#include "Timing.h"

// insert and look up through distinct but equal keys so neither a pointer
// compare nor an address hash can pass
struct TestCacheEntry: LRUCacheEntry {
    using LRUCacheEntry::LRUCacheEntry;
};

struct GatedCacheEntry: LRUCacheEntry {	// NOSONAR: copy only gates
    using LRUCacheEntry::LRUCacheEntry;
    GatedCacheEntry(const GatedCacheEntry &other): LRUCacheEntry(other) {
	if (block.exchange(false)) {
	    started.store(true);
	    while (hold.load())
		this_thread::yield();
	}
    }

    static inline atomic block = false;
    static inline atomic hold = false;
    static inline atomic started = false;
};

struct GatedResource {
    GatedResource() {
	started.store(true);
	while (hold.load())
	    this_thread::yield();
    }

    static inline atomic hold = false;
    static inline atomic started = false;
};

struct TestResource {};

class StickyClient: public DispatchObj {
public:
    StickyClient(Dispatcher &d, AsyncResourcePool<TestResource> &p,
	TestResource *w): DispatchObj(d), pool(p), waiter(p), want(w) {}

    void next(void) {
	res = want;
	waiter.getsticky(DispatchCallback(*this, got), res);
    }

    static inline atomic done = 0U;
    static inline atomic misses = 0U;

private:
    DSP_DECLARE(StickyClient, got) {
	if (res != want)
	    ++misses;
	pool.release(res);
	if (++count < 2000)
	    next();
	else
	    ++done;
    }

    uint count = 0;
    AsyncResourcePool<TestResource> &pool;
    TestResource *res = nullptr;
    AsyncResourcePool<TestResource>::Waiter waiter;
    TestResource *const want;
};

template<class F>
static bool spawn(Thread &t, F &f) {
    return t.start([](void *p) {
	(*static_cast<F *>(p))();
	return 0;
    }, &f);
}

template<typename P>
concept CachePutData = requires(LRUCache<TestCacheEntry> &cache,
    TestCacheEntry &entry, P p) { cache.put(entry, p, 1); };

static_assert(CachePutData<::byte *>);
static_assert(!CachePutData<char *>);
static_assert(!CachePutData<void *>);
static_assert(!CachePutData<const ::byte *>);

template<class H, class E>
static int check_hash(const tchar *name, const tchar *key,
    const tchar *lookup, int &tests) {
    const tstring ibuf(key), lbuf(lookup);
    unordered_map<const tchar *, int, H, E> mptr;
    unordered_map<tstring, int, H, E> mstr;
    unordered_map<tstring_view, int, H, E> mview;
    int failures = 0;

    mptr[ibuf.c_str()] = mstr[ibuf] = mview[ibuf] = 1;
    tests += 3;
    if (!mptr.contains(lbuf.c_str())) {
	tcout << T("FAIL: ") << name << T(" tchar* map test\n");
	failures++;
    }
    if (!mstr.contains(lbuf)) {
	tcout << T("FAIL: ") << name << T(" tstring map test\n");
	failures++;
    }
    if (!mview.contains(tstring_view(lbuf))) {
	tcout << T("FAIL: ") << name << T(" tstring_view map test\n");
	failures++;
    }
    return failures;
}

#define fail(msg) do { tcout << msg << T("\n"); failures++; } while (0)

static int classtests(int &tests) {
    int failures = 0;

    {
	tcout << T("Testing Config parsing and expansion...\n");
	tistringstream is(T("host = h1\nprog1.key1 = v1\nprog2.key1 = v2\n")
	    T("*.key2 = ${host}\nnum = 42\nflag = yes\nlist = a\nlist += b\n")
	    T("multi = x\\\ny\n# key3 = c\nraw = '${host}'\n[sect]\nk = sv\n"));
	Config cfg;
	const bool loaded = cfg.read(is, T("prog1"));

	tests++;
	if (!loaded || cfg.get(T("key1")) != T("v1") ||
	    cfg.get(T("key2")) != T("h1") || cfg.exists(T("prog2.key1")) ||
	    cfg.exists(T("key3")) || cfg.get(T("list")) != T("ab") ||
	    cfg.get(T("multi")) != T("xy") ||
	    cfg.get(T("raw")) != T("${host}") ||
	    cfg.get(T("k"), T(""), T("sect")) != T("sv") ||
	    cfg.get(T("num"), 0) != 42 || !cfg.get(T("flag"), false) ||
	    cfg.get(T("missing"), T("def")) != T("def"))
	    fail(T("FAIL: Config read"));
	cfg.set(T("num"), 7).set(T("half"), 0.5).set(T("on"), false);
	cfg.erase(T("key1"));
	tests++;
	if (cfg.get(T("num"), 0) != 7 || cfg.get(T("half"), 0.0) != 0.5 ||
	    cfg.get(T("on"), true) || cfg.exists(T("key1")))
	    fail(T("FAIL: Config set and erase"));
    }
    {
	Config a, b;
	tostringstream os;

	a.set(T("dir"), T("C:\\logs\\")).set(T("next"), T("n"));
	a.write(os, false);

	tistringstream is(os.str());

	tests++;
	if (!b.read(is) || b.get(T("dir")) != T("C:\\logs\\") ||
	    b.get(T("next")) != T("n"))
	    fail(T("FAIL: Config trailing backslash round trip"));
    }
    {
	Config a;
	tistringstream is(T("a=ON\nb=oN\nc=off\nd=o\n"));

	tests++;
	if (!a.read(is) || !a.get(T("a"), false) || !a.get(T("b"), false) ||
	    a.get(T("c"), true) || a.get(T("d"), true))
	    fail(T("FAIL: Config on"));
    }
    {
	Config a;
#ifdef _UNICODE
	tistringstream is(T("\xFEFF[s]\nk=v\n"));
#else
	tistringstream is("\xEF\xBB\xBF[s]\nk=v\n");
#endif

	tests++;
	if (!a.read(is) || a.get(T("k"), T(""), T("s")) != T("v"))
	    fail(T("FAIL: Config BOM"));
    }
    {
	Config a(nullptr, true), b(nullptr, true);

	a.setv(T("x"), T("1"), T("y"), T("2"));
	b.set(T("y"), T("2")).set(T("x"), T("0")).set(T("x"), T("1"));
	tests++;
	if (!a.checksum() || a.checksum() != b.checksum())
	    fail(T("FAIL: Config checksum ignores order and overrides"));
	b.clear();
	tests++;
	if (b.checksum())
	    fail(T("FAIL: Config checksum after clear"));
    }
    {
	tcout << T("Testing Timing buckets and call paths...\n");
	const unique_ptr<Timing> tmp = make_unique<Timing>(); // 32KB cache
	Timing &tm = *tmp;
	TimingEntry entry(T("c"), tm);
	vector<Timing::Row> rows;

	tm.add(T("a"), 5);
	tm.add(T("a"), 50);
	tm.add(T("b"), 2000000);
	entry.record();
	tm.start(T("outer"));
	tm.start(T("inner"));
	tm.record();
	tm.record();
	rows = tm.snapshot(true);
	tests++;
	if (rows.size() != 6 || rows[0].key != T("a") || rows[0].cnt != 2 ||
	    rows[0].tot != 55 || rows[0].cnts[0] != 1 || rows[0].cnts[1] != 1 ||
	    rows[1].key != T("b") || rows[1].cnts[6] != 1 ||
	    rows[2].key != T("c") || rows[2].cnt != 1 ||
	    rows[3].key != T("inner") || rows[4].key != T("outer") ||
	    rows[5].key != T("outer->inner") || rows[5].cnt != 1)
	    fail(T("FAIL: Timing snapshot"));
	tm.erase(T("a"));
	tests++;
	if (tm.snapshot().size() != 5)
	    fail(T("FAIL: Timing erase"));
	tm.clear();
	tests++;
	if (!tm.snapshot().empty())
	    fail(T("FAIL: Timing clear"));

	for (uint pass = 0; pass < 2; ++pass) {
	    vector<jthread> writers;
	    Timing::Row want;

	    for (uint i = 0; i < 8; ++i) {
		writers.emplace_back([&tm] {
		    for (timing_t limit : Timing::Limits) {
			tm.add(T("a"), limit);
			tm.add(T("a"), limit + 1);
		    }
		});
		for (uint j = 0; j < size(Timing::Limits); ++j) {
		    ++want.cnts[j];
		    ++want.cnts[j + 1];
		    want.tot += 2 * Timing::Limits[j] + 1;
		}
	    }
	    writers.clear();
	    rows = tm.snapshot();
	    tests++;
	    if (rows.size() != 1 || rows[0].tot != want.tot ||
		rows[0].cnt != 16 * size(Timing::Limits) ||
		!ranges::equal(rows[0].cnts, want.cnts))
		fail(T("FAIL: concurrent Timing buckets after reset"));
	    tm.clear();
	}
    }
    {
	tcout << T("Testing Prometheus OpenMetrics output...\n");
	static constexpr double bounds[] = { 0.1, 1 };
	static constexpr uint64_t counts[] = { 1, 2, 3 };
	static constexpr string_view expect =
	    "# HELP req requests\n"
	    "# TYPE req counter\n"
	    "req_total{code=\"2xx\"} 7\n"
	    "# TYPE temp_celsius gauge\n"
	    "# UNIT temp_celsius celsius\n"
	    "temp_celsius 1.5\n"
	    "# TYPE lat_seconds histogram\n"
	    "# UNIT lat_seconds seconds\n"
	    "lat_seconds_bucket{le=\"0.1\"} 1\n"
	    "lat_seconds_bucket{le=\"1\"} 3\n"
	    "lat_seconds_bucket{le=\"+Inf\"} 6\n"
	    "lat_seconds_count 6\n"
	    "lat_seconds_sum 4.25\n"
	    "# TYPE hits counter\n"
	    "hits_total{path=\"/a\"} 5\n"
	    "# EOF\n";
	PrometheusWriter w("");
	PrometheusMetrics hits(PrometheusWriter::Counter);

	w.counter({"req", "requests"}, 7, {{"code", "2xx"}});
	w.gauge({"req"}, 1);	// dropped: family reused with another type
	w.gauge({"temp", "", "celsius"}, 1.5);
	w.histogram({"lat", "", "seconds"}, bounds, counts, 4.25);
	hits.add("hits", 2, {{"path", "/a"}});
	hits.series("hits", {{"path", "/a"}}).add(3);
	hits.report(w);
	tests++;
	if (w.finish() != expect)
	    fail(T("FAIL: Prometheus output"));
    }
    {
	tcout << T("Testing Log levels and formatting...\n");
	static const tstring_view expect[] = {
	    T("info plain42t"), T("warn val=\"x y\" k=7 err=bad"),
	    T("err  streamed3"), T("note pfx with prefix"),
	    T("info macro1.5"), T("info a b"), T("debg now shown")
	};
	tstring dir = T("./.blister.XXXXXX");
	tifstream is;
	Log lg(Log::Info);
	tstring path;
	vector<tstring> lines;

	if (!tmkdtemp(dir.data())) {
	    fail(T("FAIL: Log temp directory"));
	    return failures;
	}
	path = dir + T("/test.log");
	lg.type(Log::NoTime);
	lg.file(Log::Info, path.c_str());
	lg.info(T("plain"), 42, true);
	lg.debug(T("hidden"));
	lg.warn(T("val="), T("x y"), Log::kv(T("k"), 7),
	    Log::error(T("bad")));
	lg << Log::Err << T("streamed") << 3 << endlog;
	lg << Log::Info << T("discarded") << Log::None << endlog;
	lg.prefix(T("pfx"));
	lg.note(T("with prefix"));
	lg.prefix(nullptr);
	logd(lg, T("macro hidden"));
	logi(lg, T("macro"), 1.5);
	lg.separate();
	lg.info(T("a"), T("b"));
	lg.separate(false);
	lg.level(Log::Debug);
	lg.debug(T("now shown"));
	lg.type(Log::KeyVal);
	lg.info(T("kv type"));
	(void)lg.close();
	is.open(path.c_str());
	for (tstring line; getline(is, line); )
	    lines.push_back(line);
	is.close();
	(void)tunlink(path.c_str());
	(void)trmdir(dir.c_str());
	tests++;
	if (lines.size() != std::size(expect) + 1 ||
	    !ranges::equal(span(lines).first(std::size(expect)), expect) ||
	    !lines.back().ends_with(T(" ll=information txt=\"kv type\"")))
	    fail(T("FAIL: Log output"));
	tests++;
	if (Log::str2enum(T("warn")) != Log::Warn ||
	    Log::str2enum(T("debug")) != Log::Debug)
	    fail(T("FAIL: Log level names"));
    }
    return failures;
}

static int addrtests(int &tests) {
    int failures = 0;

    {
	tcout << T("Testing CIDR ranges...\n");
	static const pair<const tchar *, bool> probes[] = {
	    { T("10.255.255.255"), true }, { T("11.0.0.0"), false },
	    { T("9.255.255.255"), false }, { T("192.168.1.15"), true },
	    { T("192.168.1.21"), false }, { T("127.0.0.1"), true },
	    { T("127.0.0.2"), false }, { T("1.2.3.4"), false },
	    { T("300.1.1.1"), false }, { T("x"), false }
	};
	const CIDR cidr(T("10.0.0.0/8, 192.168.1.10-192.168.1.20;127.0.0.1 ")
	    T("bogus 1.2.3.4/33 300.1.1.1"));
	CIDR merged(T("1.0.0.0-1.0.0.10 1.0.0.11-1.0.0.20 1.0.0.5/32"));

	tests++;
	if (!ranges::all_of(probes, [&cidr](const auto &p) {
	    return cidr.find(p.first) == p.second;
	}) || !cidr.find(0x0A000001U))
	    fail(T("FAIL: CIDR find"));
	tests++;
	if (CIDR().add(T("junk")) || CIDR().find(T("1.1.1.1")) ||
	    !merged.find(T("1.0.0.11")) || merged.find(T("1.0.0.21")) ||
	    !merged.set(T("2.2.2.2")) || merged.find(T("1.0.0.1")) ||
	    !merged.find(T("2.2.2.2")))
	    fail(T("FAIL: CIDR merge and set"));
    }
    {
	tcout << T("Testing RFC821Addr parsing...\n");
	struct Case {
	    const tchar *in;
	    tstring_view addr, local, domain, err;
	};
	static const Case cases[] = {
	    { T("<user@example.com>"), T("user@example.com"), T("user"),
		T("example.com"), T("") },
	    { T("<@a.com,@b.com:u@c.com>"), T("u@c.com"), T("u"), T("c.com"),
		T("") },
	    { T("\"a b\"@x.org"), T("\"a b\"@x.org"), T("a b"), T("x.org"),
		T("") },
	    { T("<u@[1.2.3.4]>"), T("u@[1.2.3.4]"), T("u"), T("[1.2.3.4]"),
		T("") },
	    { T("u.@x.com"), T("\"u.\"@x.com"), T("u."), T("x.com"), T("") },
	    { T("postmaster"), T("postmaster"), T("postmaster"), T(""), T("") },
	    { T("<>"), T(""), T(""), T(""), T("User address required") },
	    { T("<u@>"), T(""), T(""), T(""), T("Invalid domain") },
	    { T("u@x..com"), T(""), T(""), T(""), T("Invalid domain") },
	    { T("u@-x.com"), T(""), T(""), T(""), T("Invalid domain") },
	    { T("u@a.x-.com"), T(""), T(""), T(""), T("Invalid domain") },
	    { T("u@a-b.com"), T("u@a-b.com"), T("u"), T("a-b.com"), T("") },
	    { T("<u@x.com"), T(""), T(""), T(""), T("Unbalanced '<'") },
	    { T("u\xC3\xA9@x.com"), T(""), T(""), T(""),
		T("Non-ASCII character") }
	};
	const tchar *cmd = T("<a@b.com> SIZE=100");
	tstring err;
	const RFC821Addr param(cmd, err);
	RFC821Addr edit(T("a@b.com"));
	const RFC821Addr utf8(T("u\xC3\xA9@x.com"), true);

	for (const Case &c : cases) {
	    const RFC821Addr a(c.in);

	    tests++;
	    if (a.address() != c.addr || a.local() != c.local ||
		a.domain() != c.domain || a.error() != c.err)
		fail(T("FAIL: RFC821Addr ") << c.in << T(": ") << a.address() <<
		    T(" ") << a.error());
	}
	edit.setDomain(T("c.org"));
	edit.setLocal(T("z"));
	tests++;
	if (tstring_view(cmd) != T(" SIZE=100") || !err.empty() ||
	    param.address() != T("a@b.com") || edit.address() != T("z@c.org") ||
	    !utf8.error().empty() || !utf8.smtputf8())
	    fail(T("FAIL: RFC821Addr params, setters and SMTPUTF8"));
    }
    {
	tcout << T("Testing RFC822Addr parsing...\n");
	const RFC822Addr list(T("\"Doe, John\" <jd@x.com>, a@b.com"));
	const RFC822Addr comment(T("a@b.com (Comment Name)"));
	const RFC822Addr group(T("Group: a@b.com, c@d.com;"));
	const RFC822Addr route(T("<@r.com:u@x.com>"));
	const RFC822Addr empty(T(""));
	const RFC822Addr unclosed(T("a@b.com, <c@d.com"));
	const RFC822Addr local(T("postmaster, <>"));
	const RFC822Addr masked(T("u\xC3\xA9@x.com"));
	const RFC822Addr utf8(T("u\xC3\xA9@x.com"), true);

	tests++;
	if (list.size() != 2 || list.address() != T("<jd@x.com>") ||
	    list.address(0, true) != T("\"Doe, John\" <jd@x.com>") ||
	    list.phrase() != T("Doe, John") || list.local(1) != T("a") ||
	    list.domain(1) != T("b.com") || !list.address(5).empty())
	    fail(T("FAIL: RFC822Addr list"));
	tests++;
	if (comment.size() != 1 || comment.phrase() != T("Comment Name") ||
	    group.size() != 2 || group.address(1, false, false) != T("c@d.com") ||
	    route.route() != T("@r.com") ||
	    route.address(0, false, false) != T("@r.com:u@x.com") ||
	    empty.size())
	    fail(T("FAIL: RFC822Addr comment, group and route"));
	tests++;
	if (!masked.masked() || masked.local() != T("u==") || utf8.masked() ||
	    utf8.address() != T("<u\xC3\xA9@x.com>"))
	    fail(T("FAIL: RFC822Addr UTF-8 masking"));
	tests++;
	if (unclosed.size() != 1 || unclosed.address() != T("<a@b.com>") ||
	    local.size() != 2 || local.address() != T("<postmaster>") ||
	    local.address(1) != T("<>"))
	    fail(T("FAIL: RFC822Addr unclosed and domainless"));
    }
    return failures;
}

int tmain(int argc, const tchar * const argv[]) {
    if (argc >= 2) {
	tstring arg = argv[1];

	if (arg == T("-b") || arg == T("-r")) {
	    tifstream file;

	    if (argc >= 3) {
		file.open(argv[2], ios::binary);
		if (!file.is_open()) {
		    tcout << T("ERROR: no such file\n");
		    return 2;
		}
	    }

	    tistream &is = argc >= 3 ? file : tcin;
	    vector<tchar> content{istreambuf_iterator<tchar>(is), {}};

	    tcout << (arg == T("-b") ? bernstein_hash(content.data(),
		content.size()) : rapid_hash(content.data(), content.size() *
		sizeof (tchar))) << T("\n");
	    return 0;
	}
    }

    int failures = 0;
    int tests = 0;


    tcout << T("Testing hash and string functors...\n");
    failures += check_hash<strhash, streq>(T("strhash"), T("key"), T("key"),
	tests);
    failures += check_hash<strihash, strieq>(T("strihash"), T("Key"),
	T("kEY"), tests);
    failures += check_hash<striasciihash, strieq>(T("striasciihash"),
	T("Key"), T("kEY"), tests);
    {
	tcout << T("Testing compile-time hashing of string literals...\n");
	constexpr strhash sh;
	constexpr strihash sih;
	constexpr striasciihash sah;

	static_assert(sh(T("abc")) == sh(T("abc")),
	    "strhash must be constexpr-evaluable for string literals");
	static_assert(sih(T("ABC")) == sih(T("abc")),
	    "strihash must be constexpr-evaluable and case-insensitive");
	static_assert(sah(T("ABC")) == sah(T("abc")),
	    "striasciihash must be constexpr-evaluable and case-insensitive");
	static_assert(sh(T("abc")) != sh(T("abcd")),
	    "strhash must distinguish different-length literals");
    }
    {
	tcout << T("Testing strless functor...\n");
	map<tstring, tstring, strless> map_string;
	map_string[T("zebra")] = T("last");
	map_string[T("apple")] = T("first");
	tests++;
	auto it1 = map_string.begin();
	if (it1->first != T("apple") || it1->second != T("first"))
	    fail(T("FAIL: strless map first item test"));
	tests++;
	auto it2 = next(it1);
	if (it2->first != T("zebra") || it2->second != T("last"))
	    fail(T("FAIL: strless map second item test"));
	map<tstring_view, tstring, strless> map_view;
	tstring key1 = T("zebra");
	tstring key2 = T("apple");
	map_view[tstring_view(key1)] = T("last");
	map_view[tstring_view(key2)] = T("first");
	tests++;
	auto it3 = map_view.begin();
	if (it3->first != T("apple") || it3->second != T("first"))
	    fail(T("FAIL: strless string_view map first item test"));
	tests++;
	auto it4 = next(it3);
	if (it4->first != T("zebra") || it4->second != T("last"))
	    fail(T("FAIL: strless string_view map second item test"));
    }
    {
	tcout << T("Testing striless functor...\n");
	map<tstring, tstring, striless> map_string;
	map_string[T("Zebra")] = T("last");
	map_string[T("Apple")] = T("first");
	tests++;
	auto it1 = map_string.begin();
	if (it1->first != T("Apple") || it1->second != T("first"))
	    fail(T("FAIL: striless map first item test"));
	tests++;
	auto it2 = next(it1);
	if (it2->first != T("Zebra") || it2->second != T("last"))
	    fail(T("FAIL: striless map second item test"));
	map<tstring_view, tstring, striless> map_view;
	tstring key1 = T("Zebra");
	tstring key2 = T("Apple");
	map_view[tstring_view(key1)] = T("last");
	map_view[tstring_view(key2)] = T("first");
	tests++;
	auto it3 = map_view.begin();
	if (it3->first != T("Apple") || it3->second != T("first"))
	    fail(T("FAIL: striless string_view map first item test"));
	tests++;
	auto it4 = next(it3);
	if (it4->first != T("Zebra") || it4->second != T("last"))
	    fail(T("FAIL: striless string_view map second item test"));
	// a case-insensitive prefix must sort first
	map<tstring, tstring, striless> map_prefix;
	map_prefix[T("abcd")] = T("longer");
	map_prefix[T("ABC")] = T("shorter");
	tests++;
	auto itp1 = map_prefix.begin();
	if (itp1->first != T("ABC") || itp1->second != T("shorter"))
	    fail(T("FAIL: striless prefix ordering first item test"));
	tests++;
	auto itp2 = next(itp1);
	if (itp2->first != T("abcd") || itp2->second != T("longer"))
	    fail(T("FAIL: striless prefix ordering second item test"));
    }
    {
	tcout << T("Testing heterogeneous lookups...\n");
	unordered_map<tstring, tstring, strhash, streq> map_hetero;
	map_hetero[T("key")] = T("value");
	tests++;
	auto it1 = map_hetero.find(T("key"));
	if (it1 == map_hetero.end() || it1->second != T("value"))
	    fail(T("FAIL: Heterogeneous lookup with const char*"));
	tstring_view sv_key = T("key");
	tests++;
	if (auto it2 = map_hetero.find(sv_key); it2 == map_hetero.end() ||
	    it2->second != T("value"))
	    fail(T("FAIL: Heterogeneous lookup with string_view"));
	tests++;
	if (map_hetero.contains(tstring_view(T("nokey"))))
	    fail(T("FAIL: Negative heterogeneous lookup with string_view"));
	unordered_map<tstring, tstring, strihash, strieq> map_case_hetero;
	map_case_hetero[T("KEY")] = T("value");
	tests++;
	auto it3 = map_case_hetero.find(T("key"));
	if (it3 == map_case_hetero.end() || it3->second != T("value"))
	    fail(T("FAIL: Case-insensitive heterogeneous lookup"));
	// string_view on both sides takes the generic stringieq path
	tests++;
	if (auto it3v = map_case_hetero.find(tstring_view(T("key"))); it3v ==
	    map_case_hetero.end() || it3v->second != T("value"))
	    fail(T("FAIL: Case-insensitive heterogeneous")
		T(" lookup with string_view"));
	tests++;
	if (map_case_hetero.contains(tstring_view(T("nokey"))))
	    fail(T("FAIL: Negative case-insensitive")
		T(" heterogeneous lookup with string_view"));
	map<tstring, tstring, strless> map_ordered_hetero;
	map_ordered_hetero[T("key")] = T("value");
	tests++;
	auto it4 = map_ordered_hetero.find(T("key"));
	if (it4 == map_ordered_hetero.end() || it4->second != T("value"))
	    fail(T("FAIL: Heterogeneous lookup with ordered map"));
	// string_view on both sides takes the generic stringless path
	tests++;
	if (auto it4v = map_ordered_hetero.find(tstring_view(T("key")));
	    it4v == map_ordered_hetero.end() || it4v->second != T("value"))
	    fail(T("FAIL: Heterogeneous lookup with ordered")
		T(" map (string_view)"));
	tests++;
	if (map_ordered_hetero.contains(tstring_view(T("nokey"))))
	    fail(T("FAIL: Negative heterogeneous lookup with ordered map"));
	map<tstring, tstring, striless> map_iordered_hetero;
	map_iordered_hetero[T("Key")] = T("value");
	tests++;
	auto it5 = map_iordered_hetero.find(T("KEY"));
	if (it5 == map_iordered_hetero.end() || it5->second != T("value"))
	    fail(T("FAIL: Case-insensitive heterogeneous")
		T(" lookup with ordered map"));
	tests++;
	if (auto it5v = map_iordered_hetero.find(tstring_view(T("key")));
	    it5v == map_iordered_hetero.end() || it5v->second != T("value"))
	    fail(T("FAIL: Case-insensitive heterogeneous")
		T(" lookup with ordered map (string_view)"));
	tests++;
	if (map_iordered_hetero.contains(tstring_view(T("nokey"))))
	    fail(T("FAIL: Negative case-insensitive")
		T(" heterogeneous lookup with ordered map"));
    }
WARN_PUSH_DISABLE(-Warray-bounds)	// false positive
    // partially filled arrays must hash strlen, not N - 1
    {
	tcout << T("Testing mutable buffer keys...\n");
	tchar buf[32] = T("key");
	const tchar *bufp = buf;

	tests++;
	if (strhash()(buf) != strhash()(T("key")) || strhash()(buf) !=
	    strhash()(bufp))
	    fail(T("FAIL: strhash mutable buffer test"));
	tests++;
	if (strihash()(buf) != strihash()(T("KEY")))
	    fail(T("FAIL: strihash mutable buffer test"));
	tests++;
	if (striasciihash()(buf) != striasciihash()(T("KEY")))
	    fail(T("FAIL: striasciihash mutable buffer test"));
	unordered_map<tstring, tstring, strhash, streq> map_buf;
	map_buf[T("key")] = T("value");
	tests++;
	if (!map_buf.contains(buf))
	    fail(T("FAIL: Heterogeneous lookup with mutable buffer"));
    }
WARN_POP()
    // Every key representation must hash identically across the 4 char
    // unrolled loop boundaries
    {
	tcout << T("Testing hash consistency across key types...\n");
	static const tchar src[] = T("aBcDeFgHi");

	for (size_t len = 0; len < size(src); ++len) {
	    tstring s(src, len);
	    tstring_view sv(s);
	    const tchar *p = s.c_str();

	    tests++;
	    if (stringhash(s) != stringhash(sv) || stringhash(s) !=
		stringhash(p) || stringihash(s) != stringihash(p) ||
		stringiasciihash(sv) != stringiasciihash(p))
		fail(T("FAIL: Hash consistency for length ") << len);
	}
	tests++;
	if (stringhash(T("aBcDe")) != stringhash(tstring(T("aBcDe"))))
	    fail(T("FAIL: Literal vs tstring hash consistency"));
    }
    // ASCII folding must only touch A-Z
    {
	tcout << T("Testing ASCII case folding range...\n");
	tests++;
	if (striasciihash()(T("@")) == striasciihash()(T("`")) ||
	    strihash()(T("[")) == strihash()(T("{")))
	    fail(T("FAIL: ASCII fold outside A-Z test"));
	tests++;
	if (striasciihash()(T("A")) != striasciihash()(T("a")) ||
	    striasciihash()(T("Z")) != striasciihash()(T("z")))
	    fail(T("FAIL: ASCII fold A-Z test"));
    }
    // rapid_hash must be constexpr and match the void * runtime version for
    // every length branch
    {
	tcout << T("Testing rapid_hash...\n");
	static_assert(rapid_hash("abcdefgh", 8) != rapid_hash("abcdefgi", 8),
	    "rapid_hash must be constexpr-evaluable");
	static constexpr char data[] =
	    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
	static constexpr strhash_t ct17 = rapid_hash(data, 17);
	static constexpr strhash_t ct100 = rapid_hash(data, 100);
	// rapidhash V3 Micro reference values pin every length branch
	static_assert(rapid_hash("", 0) == 0x0338dc4be2cecdaeULL &&
	    rapid_hash("abc", 3) == 0xcb475beafa9c0da2ULL &&
	    ct17 == 0x62b040278b0412a6ULL && ct100 == 0x0ffec321561ba50fULL,
	    "rapid_hash must match rapidhash V3 Micro");
	static const size_t lens[] = {
	    0, 1, 3, 4, 7, 8, 15, 16, 17, 47, 48, 49, 100
	};

	for (size_t len : lens) {
	    tests++;
	    if (rapid_hash(data, len) != rapid_hash((const void *)data, len))
		fail(T("FAIL: rapid_hash consistency for length ") << len);
	}
	tests++;
	if (ct17 != rapid_hash((const void *)data, 17) || ct100 !=
	    rapid_hash((const void *)data, 100))
	    fail(T("FAIL: rapid_hash compile-time vs runtime test"));
    }
    // bounded parsing must stop at the first non-digit like atou
    {
	tcout << T("Testing bounded integer parsing...\n");
	static const tchar *nums[] = {
	    T("0"), T("30"), T("30s"), T("1.5"), T("12345678x"),
	    T("1234567890123456789"), T(" 12"), T("-5"), T("-123456789")
	};

	for (const tchar *n : nums) {
	    size_t len = tstrlen(n);

	    tests++;
	    if (atoun<ulong>(n, len) != atou<ulong>(n) || atoin<long>(n, len) !=
		atoi<long>(n))
		fail(T("FAIL: Bounded integer parse of ") << n);
	}
    }
    // every pointer / array / string / string_view pairing must agree with
    // the std::string result for both char types
    {
	tcout << T("Testing string compare type matrix...\n");
	static const char *words[] = {
	    "", "a", "A", "abc", "ABC", "abd", "abcd", "ABCD", "Zebra", "zebra"
	};
	int bad = 0;

	auto check = [&]<typename C>(C) {
	    using S = basic_string<C>;

	    for (const char *wa : words) {
		for (const char *wb : words) {
		    S sa(wa, wa + strlen(wa)), sb(wb, wb + strlen(wb));
		    S la(sa), lb(sb);
		    C ma[16] = {}, mb[16] = {};
		    C *pa = ma, *pb = mb;
		    const C *ca = sa.c_str(), *cb = sb.c_str();
		    basic_string_view<C> va(sa), vb(sb);

		    ranges::copy(sa, ma);
		    ranges::copy(sb, mb);
		    for (auto &c : la)
			c = (C)(c >= 'A' && c <= 'Z' ? c + 32 : c);
		    for (auto &c : lb)
			c = (C)(c >= 'A' && c <= 'Z' ? c + 32 : c);

		    int rc = sa.compare(sb), ric = la.compare(lb);
		    auto sgn = [](int v) { return clamp(v, -1, 1); };
		    auto miss = [&](const auto &a, const auto &b) {
			return stringeq(a, b) == (rc == 0) &&
			    stringieq(a, b) == (ric == 0) &&
			    stringless(a, b) == (rc < 0) &&
			    sgn(stringcmp(a, b)) == sgn(rc) &&
			    sgn(stringicmp(a, b)) == sgn(ric) ? 0 : 1;
		    };

		    bad += miss(pa, pb) + miss(pa, cb) + miss(ca, pb) +
			miss(ca, cb) + miss(ma, mb) + miss(ma, cb) +
			miss(pa, mb) + miss(sa, pb) + miss(sa, mb) +
			miss(sa, cb) + miss(ca, sb) + miss(ma, sb) +
			miss(sa, sb) + miss(va, vb) + miss(sa, vb) +
			miss(va, sb) + miss(ca, vb) + miss(va, cb) +
			miss(ma, vb) + miss(va, mb) + miss(pa, vb) +
			miss(va, pb);
		}
	    }
	};

	check(char {});
	check(wchar_t {});
	tests++;
	if (bad)
	    fail(T("FAIL: string compare type matrix, ") << bad << T(" bad"));
    }
    {
	tcout << T("Testing LRU cache ownership and expiration...\n");
	static constexpr char key[] = "cache key";
	LRUCache<TestCacheEntry> cache(64, 0);
	TestCacheEntry entry(key, sizeof (key) - 1);
	::byte *data = new ::byte[4] { 1, 2, 3, 4 };

	tests++;
	if (!cache.put(entry, data, 4) ||
	    cache.get(key, sizeof (key) - 1).value().get() != data)
	    fail(T("FAIL: LRU cache byte ownership"));
	cache.resize(64, 60000);
	tests++;
	if (!cache.get(key, sizeof (key) - 1))
	    fail(T("FAIL: LRU cache enable expiration"));
    }
    {
	tcout << T("Testing concurrent LRU expiration changes...\n");
	static constexpr char key[] = "racing key";
	LRUCache<GatedCacheEntry> cache(64, 0);
	GatedCacheEntry entry(key, sizeof (key) - 1);
	::byte *data = new ::byte[1] {};
	auto put = [&cache, &entry, data] { cache.put(entry, data, 1); };
	Thread inserter;

	GatedCacheEntry::hold.store(true);
	GatedCacheEntry::started.store(false);
	GatedCacheEntry::block.store(true);
	(void)spawn(inserter, put);
	while (!GatedCacheEntry::started.load())
	    this_thread::yield();
	cache.resize(64, 60000);
	GatedCacheEntry::hold.store(false);
	(void)inserter.wait();
	tests++;
	if (!cache.get(key, sizeof (key) - 1))
	    fail(T("FAIL: LRU cache concurrent expiration change"));
    }
    {
	tcout << T("Testing concurrent Thread waits...\n");
	bool ok = true;

	for (int i = 0; i < 50; ++i) {
	    auto nap = [] { msleep(1); };
	    Thread t, waiter, poller;
	    auto wait = [&t] { (void)t.wait(); };
	    auto poll = [&t] {
		while (!t.wait(0))
		    this_thread::yield();
	    };

	    (void)spawn(t, nap);
	    (void)spawn(waiter, wait);
	    (void)spawn(poller, poll);
	    ok = waiter.wait() && poller.wait() && ok;
	}
	tests++;
	if (!ok)
	    fail(T("FAIL: concurrent Thread wait"));
    }
    {
	tcout << T("Testing LifoSemaphore timeouts racing releases...\n");
	static constexpr uint Releases = 20000;
	LifoSemaphore sem;
	atomic<uint> got = 0, unused = 0;
	atomic done = false;
	auto take = [&done, &sem, &got] {
	    while (!done.load()) {
		if (sem.try_acquire_for(1))
		    ++got;
	    }
	};
	auto give = [&sem, &unused, &done] {
	    for (uint u = 0; u < Releases; ++u)
		unused += sem.release();
	    done.store(true);
	};
	Thread takers[4], giver;

	for (Thread &t : takers)
	    (void)spawn(t, take);
	(void)spawn(giver, give);
	(void)giver.wait();
	for (Thread &t : takers)
	    (void)t.wait();
	tests++;
	if (got.load() + unused.load() != Releases || sem.waiting())
	    fail(T("FAIL: LifoSemaphore release accounting"));
    }
    {
	tcout << T("Testing resource pool shrink synchronization...\n");
	ResourcePool<GatedResource> pool(1);
	const GatedResource *resource;
	atomic limited = false;
	auto create = [&pool, &resource] { resource = pool.get(); };
	auto limit = [&pool, &limited] {
	    pool.limit(0);
	    limited.store(true);
	};
	Thread creator, limiter;

	GatedResource::started.store(false);
	GatedResource::hold.store(true);
	(void)spawn(creator, create);
	while (!GatedResource::started.load())
	    this_thread::yield();
	(void)spawn(limiter, limit);
	this_thread::sleep_for(chrono::milliseconds(20));
	bool waited = !limited.load();

	GatedResource::hold.store(false);
	(void)creator.wait();
	this_thread::sleep_for(chrono::milliseconds(20));
	waited = waited && !limited.load();
	pool.release(resource);
	(void)limiter.wait();
	tests++;
	if (!waited || pool.size())
	    fail(T("FAIL: ResourcePool pending creation shrink"));
    }
    {
	ResourcePool<TestResource> pool(2, 2);
	const TestResource *first = pool.get();
	const TestResource *second = pool.allocate();
	const TestResource *acquired = nullptr;
	atomic limited = false;
	atomic got = false;
	auto limit = [&pool, &limited] {
	    pool.limit(1);
	    limited.store(true);
	};
	auto get = [&pool, &acquired, &got] {
	    acquired = pool.get();
	    got.store(true);
	};
	Thread getter, limiter;

	(void)spawn(limiter, limit);
	this_thread::sleep_for(chrono::milliseconds(20));
	(void)spawn(getter, get);
	this_thread::sleep_for(chrono::milliseconds(20));
	bool blocked = !limited.load() && !got.load();

	pool.release(second);
	(void)limiter.wait();
	(void)getter.wait();
	pool.release(first);
	pool.release(acquired);
	tests++;
	if (!blocked || pool.size() != 1)
	    fail(T("FAIL: ResourcePool acquisition during shrink"));
    }
    {
	tcout << T("Testing resource pool sticky handoff...\n");
	ResourcePool<TestResource> pool(2);
	TestResource *res[2] = { pool.get(), pool.get() };
	atomic idx = 0U, misses = 0U;
	auto stick = [&pool, &idx, &misses, &res] {
	    const TestResource *want = res[idx++ % 2];

	    for (uint i = 0; i < 2000; ++i) {
		const TestResource *p = pool.getsticky(want);

		if (p != want)
		    ++misses;
		pool.release(p);
	    }
	};
	Thread threads[8];

	for (Thread &t : threads)
	    (void)spawn(t, stick);
	pool.release(res[0]);
	pool.release(res[1]);
	for (Thread &t : threads)
	    (void)t.wait();
	tests++;
	if (misses.load() || pool.size() != 2)
	    fail(T("FAIL: ResourcePool sticky handoff"));
    }
    {
	ResourcePool<TestResource> pool(2);
	const TestResource *first = pool.get(), *second = pool.get();
	const TestResource *acquired = nullptr;
	auto stick = [&pool, &acquired, second] {
	    acquired = pool.getsticky(second);
	};
	auto limit = [&pool] { pool.limit(1); };
	Thread sticker, limiter;

	(void)spawn(sticker, stick);
	this_thread::sleep_for(chrono::milliseconds(20));
	(void)spawn(limiter, limit);
	this_thread::sleep_for(chrono::milliseconds(20));
	pool.release(second);
	(void)limiter.wait();
	pool.release(first);
	(void)sticker.wait();
	tests++;
	if (acquired != first || pool.size() != 1)
	    fail(T("FAIL: ResourcePool sticky wait on reaped resource"));
	pool.release(acquired);
    }
    {
	tcout << T("Testing dispatcher progress with blocked callbacks...\n");
	static Semaphore entered, resume, proceed;
	static atomic_uint turns;
	static uint observed;
	const uint count = min(Processor::count() + 3, 32U);
	Config cfg;
	Dispatcher dspr(cfg);
	deque<DispatchObj> jobs;
	DispatchObj repeat(dspr, [](DispatchObj *obj) {
	    if (!turns) {
		entered.release();
		proceed.acquire();
	    }
	    if (++turns < 3)
		obj->ready();
	});
	DispatchObj fast(dspr, [](DispatchObj *) {
	    observed = turns;
	    entered.release();
	});
	uint running = 0;
	bool ok;

	if (!dspr.start(count + 1)) {
	    tcout << T("ERROR: dispatcher start failed\n");
	    return 1;
	}
	for (uint i = 0; i < count; ++i)
	    jobs.emplace_back(dspr).ready([](DispatchObj *) {
		entered.release();
		resume.acquire();
	    });
	while (running < count && entered.try_acquire_for(5000))
	    ++running;
	msleep(5);	// Let the queue stay idle past the stall interval.
	repeat.ready();
	ok = running == count && entered.try_acquire_for(5000);
	if (ok)
	    fast.ready();
	proceed.release();
	ok = ok && entered.try_acquire_for(5000);
	resume.release(count);
	dspr.stop();
	tests++;
	if (!ok || observed != 2)
	    fail(T("FAIL: dispatcher did not yield after one follow-up"));
    }
    {
	tcout << T("Testing async resource pool sticky handoff...\n");
	Config cfg;
	Dispatcher dspr(cfg);
	AsyncResourcePool<TestResource> pool(dspr, 2);
	TestResource *res[2] = { pool.allocate(), pool.allocate() };
	vector<unique_ptr<StickyClient>> clients;
	const auto deadline = chrono::steady_clock::now() +
	    chrono::seconds(30);
	bool ok;

	if (!dspr.start(4)) {
	    tcout << T("ERROR: dispatcher start failed\n");
	    return 1;
	}
	clients.reserve(8);
	for (uint i = 0; i < 8; ++i)
	    clients.push_back(make_unique<StickyClient>(dspr, pool,
		res[i % 2]));
	for (const auto &c : clients)
	    c->next();
	pool.release(res[0]);
	pool.release(res[1]);
	while (StickyClient::done.load() < clients.size() &&
	    chrono::steady_clock::now() < deadline)
	    this_thread::sleep_for(chrono::milliseconds(1));
	ok = StickyClient::done.load() == clients.size() &&
	    !StickyClient::misses.load() && pool.size() == 2;
	dspr.stop();
	tests++;
	if (!ok)
	    fail(T("FAIL: AsyncResourcePool sticky handoff"));
    }
    {
	tcout << T("Testing empty string views...\n");
	const tstring_view empty;

	tests++;
	if (!stringeq(T(""), empty) || stringcmp(T(""), empty) ||
	    !stringieq(empty, empty) || stringicmp(empty, empty) ||
	    cstrncmp<tchar>(nullptr, nullptr, 0) ||
	    cstrnicmp<tchar>(nullptr, nullptr, 0))
	    fail(T("FAIL: Empty string_view comparison"));
    }
    {
	tcout << T("Testing wide to_chars capacity...\n");
	char narrow[512];
	wchar_t wide[512];
	auto nr = to_chars(narrow, narrow + size(narrow), 1e300,
	    chars_format::fixed, 6);
	auto wr = to_chars(wide, wide + size(wide), 1e300,
	    chars_format::fixed, 6);
	bool same = nr.ec == errc() && wr.ec == errc() &&
	    nr.ptr - narrow == wr.ptr - wide;

	for (ptrdiff_t i = 0; same && i < nr.ptr - narrow; ++i)
	    same = wide[i] == (wchar_t)(uchar)narrow[i];
	tests++;
	if (!same)
	    fail(T("FAIL: Wide to_chars output over 128 characters"));
    }
    {
	tcout << T("Testing bufferstream numeric writes...\n");
	int bad = 0;
	auto check = [&]<typename C>(C) {
	    static constexpr char expected[] = "-123 1.5";
	    bufferstream<C> strm;

	    strm.write(-123).write(C(' ')).write(1.5);
	    const auto out = strm.view();
	    if (out.size() != size(expected) - 1)
		return 1;
	    for (size_t i = 0; i < out.size(); ++i)
		if (out[i] != (C)expected[i])
		    return 1;
	    return 0;
	};

	bad += check(char {});
	bad += check(wchar_t {});
	bad += check(char16_t {});
	bad += check(char32_t {});
	tests++;
	if (bad)
	    fail(T("FAIL: bufferstream numeric character conversion"));
    }
    {
	tcout << T("Testing bufferstream reset and aliasing...\n");
	bufferstream<char> strm;
	const char *nullstr = nullptr;

	strm << nullstr;
	strm << hex << setw(8) << setprecision(2);
	strm.reset();
	strm << 255 << ' ' << 1.5;
	tests++;
	if (!strm.good() || strm.view() != "255 1.5" || strm.width() ||
	    strm.precision() != 6 || strm.tie())
	    fail(T("FAIL: bufferstream reset state"));
	strm.str("abcdefghij");
	strm.str(strm.view().substr(3));
	tests++;
	if (strm.view() != "defghij")
	    fail(T("FAIL: bufferstream aliased str"));
	strm << hex;
	strm.str("0x");
	strm << 255;
	tests++;
	if (strm.view() != "0xff")
	    fail(T("FAIL: bufferstream str preserves formatting"));
    }
    {
	class MockStream {
	public:
	    int read(void *buf, uint) const {
		if (readone)
		    return 0;
		*(char *)buf = 'x';
		readone = true;
		return 1;
	    }
	    int write(const void *, uint) const { return 0; }
	    ssize_t writev(iovec *, int) const { return 0; }

	private:
	    mutable bool readone = false;
	};

	tcout << T("Testing unbuffered faststreambuf fill...\n");
	MockStream mock;
	faststreambuf strm(mock, 0);
	bool okay = strm.sgetc() == 'x' && strm.fill() < 0 &&
	    strm.avail() == "x";

	tests++;
	if (!okay)
	    fail(T("FAIL: Unbuffered faststreambuf fill"));
    }
    // aligned addresses must not leave the low hash bits constant
    {
	tcout << T("Testing ptrhash functor...\n");
	static const char objs[1000][16] = {};
	bool seen[64] = {};
	int distinct = 0;

	for (const auto &o : objs) {
	    size_t slot = ptrhash<char>()(o) & 63;

	    if (!seen[slot]) {
		seen[slot] = true;
		++distinct;
	    }
	}
	tests++;
	if (distinct < 48)
	    fail(T("FAIL: ptrhash low bits cover ") << distinct << T("/64"));
    }
    failures += classtests(tests);
    failures += addrtests(tests);
    tcout << T("Test Results: ") << (tests - failures) << T("/") << tests <<
	T(" tests passed\n");
    if (failures > 0)
	tcout << T("Failed tests: ") << failures << T("\n");
    else
	tcout << T("All stdapi tests passed\n");
    return failures;
}
