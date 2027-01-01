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
#include <format>
#include "Log.h"
#include "Timing.h"

// UNIX loaders may try to construct static objects > 1 time
static Timing &_dtiming(void) {
    static Timing timing;

    return timing;
}

Timing &dtiming(_dtiming());

Timing::Stats *Timing::Stats::newstats(const tchar *k, uint klen, strhash_t h) {
    Stats *s;

    if (!klen)
	klen = (uint)tstrlen(k);
    const size_t bytes = offsetof(Stats, key) + ((size_t)klen + 1) *
	sizeof (tchar);

    s = (Stats *)operator new(max(bytes, sizeof (Stats)),
	align_val_t(alignof (Stats)));
    new (s) Stats(h, klen);
    memcpy(s->key, k, (size_t)klen * sizeof (tchar));
    s->key[klen] = 0;
    return s;
}

Timing::~Timing() {
    for (const timingmap *m : { &tmap, &retired }) {
	for (const auto &[hash, stats] : *m)
	    Stats::delstats(stats);
    }
}

void Timing::add(const tchar *key, uint klen, strhash_t hash, timing_t diff) {
    static atomic_uint seq;
    static thread_local const bool odd = seq.fetch_add(1,
	memory_order_relaxed) & 1;
    uint idx = hash & (CACHESIZE - 1);
    Stats *stats;
    const uint slot = LIKELY(diff <= Limits[1]) ? (uint)(diff > Limits[0]) :
	(uint)(lower_bound(Limits + 2, end(Limits), diff) - Limits);

    stats = cache[idx].load(memory_order_acquire);
    // the adjacent slot absorbs a cache collision between 2 hot keys
    if (UNLIKELY(!(stats && stats->hash == hash)))
	stats = cache[idx ^ 1].load(memory_order_acquire);
    if (UNLIKELY(!(stats && stats->hash == hash))) {
	lck.lock_shared();
	auto it = tmap.find(hash);
	if (it == tmap.end()) {
	    lck.unlock_shared();
	    lck.lock();
	    auto [pos, inserted] = tmap.try_emplace(hash);
	    if (inserted) {
		auto old = retired.extract(hash);

		if (old) {
		    pos->second = old.mapped();
		    for (auto *p : { &pos->second->a, &pos->second->b }) {
			p->tot.store(0, memory_order_relaxed);
			for (auto &c : p->cnts)
			    c.store(0, memory_order_relaxed);
		    }
		} else {
		    pos->second = Stats::newstats(key, klen, hash);
		}
	    }
	    stats = pos->second;
	    lck.downlock();
	} else {
	    stats = it->second;
	}

	// store under lock so clear() and erase() cannot be undone
	const Stats *cur = cache[idx].load(memory_order_relaxed);

	if (cur && cur->hash != hash)
	    idx ^= 1;
	cache[idx].store(stats, memory_order_release);
	lck.unlock_shared();
    }
    auto &s = odd ? stats->b : stats->a;

    s.cnts[slot].fetch_add(1, memory_order_relaxed);
    s.tot.fetch_add(diff, memory_order_relaxed);
}

void Timing::clear() {
    lck.lock();
    for (auto &entry : cache)
	entry.store(nullptr, memory_order_relaxed);
    retired.merge(tmap);
    lck.unlock();
}

tstring Timing::data(bool sort_key, uint columns) const {
    uint begin = 0, last = 0;
    tstring s;
    vector<Row> rows(snapshot(sort_key));
    static constexpr const tchar *hdrs[TIMINGSLOTS] = {
	T("10u"), T(".1m"), T("1m"), T("10m"), T(".1s"), T("1s"),
	T("5s"), T("10s"), T("30s"), T("...")
    };

    columns = min(columns, TIMINGSLOTS);
    for (const Row &row : rows) {
	for (uint u = TIMINGSLOTS; u-- > last; ) {
	    if (row.cnts[u]) {
		last = u;
		break;
	    }
	}
    }
    begin = (!columns || last < columns) ? 0 : last - columns + 1;
    s.reserve(rows.size() * (columns ? 60 : 90) + 200);
    s = columns ? T("key                            msec   cnt   avg") :
	T("key,tot_us,cnt,avg_us");

    auto out = back_inserter(s);

    for (uint u = begin; u <= last; ++u) {
	if (columns)
	    format_to(out, T("{:>4}"), hdrs[u]);
	else
	    format_to(out, T(",{}"), hdrs[u]);
    }
    s += '\n';
    for (const Row &row : rows) {
	const uint64_t scnt = row.cnt, tot = row.tot;
	uint64_t sum = 0;

	if (columns) {
	    // keep the leaf end of long stack paths
	    static constexpr size_t MAXKEY = 109;
	    tstring_view key(row.key);
	    const tstring cnt = scnt >= 10000000ULL ?
		std::format(T("{:4}m"), scnt / 1000000) : scnt >= 10000ULL ?
		std::format(T("{:4}k"), scnt / 1000) :
		std::format(T("{:5}"), scnt);

	    if (key.size() > MAXKEY)
		key.remove_prefix(key.size() - MAXKEY);
	    for (uint u = 0; u <= begin; ++u)
		sum += row.cnts[u];
	    if (tot)
		format_to(out, T("{:<29}{:>6}{:>6}{:>6}"), key, format(tot),
		    cnt, format(scnt ? tot / scnt : 0));
	    else
		format_to(out, T("{:<35}{:>6}"), key, cnt);
	} else {
	    const bool quote = row.key.find_first_of(T(", \t\r\n\"")) !=
		row.key.npos;

	    if (quote)
		s += '"';
	    for (const tchar c : row.key) {
		if (c == '"')
		    s += '"';
		s += c;
	    }
	    if (quote)
		s += '"';
	    format_to(out, T(",{},{},{}"), tot, scnt, scnt ? tot / scnt : 0);
	}
	for (uint u = begin; u <= last && (tot || !columns); ++u) {
	    const uint64_t cnt = (columns && u == begin) ? sum : row.cnts[u];

	    if (!columns)
		format_to(out, T(",{}"), cnt);
	    else if (cnt == 0)
		s += T("    ");
	    else if (cnt < 100)
		format_to(out, T(" {:3}"), cnt);
	    else if (cnt >= scnt)
		s += T("   *");
	    else
		format_to(out, T(" {:2}%"), cnt * 100 / scnt);
	}
	auto trim = s.find_last_not_of(' ');
	if (trim != s.npos)
	    s.erase(trim + 1);
	s += '\n';
    }
    return s;
}

void Timing::erase(strhash_t hash) {
    lck.lock();

    auto node = tmap.extract(hash);

    if (node) {
	const uint idx = hash & (CACHESIZE - 1);

	for (uint u : { idx, idx ^ 1 }) {
	    Stats *expected = node.mapped();

	    cache[u].compare_exchange_strong(expected, nullptr,
		memory_order_relaxed);
	}
	retired.insert(std::move(node));
    }
    lck.unlock();
}

tstring Timing::format(timing_t t) {
    if (t < 10000LLU)
	return std::format(T("{:.3f}"), (double)t / 1000.0);
    else if (t < 100000LLU)
	return std::format(T("{:.2f}"), (double)t / 1000.0);
    else if (t < 1000000LLU)
	return std::format(T("{}"), t / 1000LLU);
    else if (t < 100000000LLU)
	return std::format(T("{:.1f}k"), (double)t / 1000000.0);
    else if (t < 1000000000LLU)
	return std::format(T("{}k"), t / 1000000LLU);
    else if (t < 100000000000LLU)
	return std::format(T("{:.1f}m"), (double)t / 1000000000.0);
    else if (t < 1000000000000LLU)
	return std::format(T("{}m"), t / 1000000000LLU);
    return std::format(T("{}g"), t / 1000000000000LLU);
}

void Timing::record(void) {
    Tlsdata &tlsd(*tls);

    if (tlsd.entries.empty()) {
	stop();			// logs the mismatch
	return;
    }

    const auto &entry = tlsd.entries.back();
    const timing_t diff = now() - entry.start;
    const size_t off = entry.pathlen ? entry.pathlen + 2 : 0;

    if (entry.pathlen)
	add(tlsd.path, diff);
    add(tlsd.path.data() + off, (uint)(tlsd.path.size() - off), entry.hash,
	diff);
    tlsd.path.resize(entry.pathlen);
    tlsd.entries.pop_back();
}

void Timing::restart() {
    Tlsdata &tlsd(*tls);

    if (!tlsd.entries.empty())
	tlsd.entries.back().start = now();
}

void Timing::start(Tlsdata &tlsd, tstring_view key, strhash_t hash) {
    size_t len = tlsd.path.size();

    if (len)
	tlsd.path += T("->");
    tlsd.path += key;
    tlsd.entries.emplace_back(hash, now(), len);
}

void Timing::stop() {
    Tlsdata &tlsd(*tls);

    if (tlsd.entries.empty()) {
	dloge(Log::mod(T("Timing")), T("stack mismatch"));
    } else {
	tlsd.path.resize(tlsd.entries.back().pathlen);
	tlsd.entries.pop_back();
    }
}

vector<Timing::Row> Timing::snapshot(bool sort_key) const {
    return snapshot(sort_key, size_t(-1));
}

vector<Timing::Row> Timing::snapshot(bool sort_key, size_t top) const {
    vector<Row> rows;

    lck.lock_shared();
    rows.reserve(tmap.size());
    for (const auto &[hash, stats] : tmap) {
	Row &row = rows.emplace_back();

	row.key.assign(stats->key, stats->klen);
	row.tot = stats->a.tot.load(memory_order_relaxed) +
	    stats->b.tot.load(memory_order_relaxed);
	for (uint u = 0; u < TIMINGSLOTS; ++u) {
	    row.cnts[u] = stats->a.cnts[u].load(memory_order_relaxed) +
		stats->b.cnts[u].load(memory_order_relaxed);
	    row.cnt += row.cnts[u];
	}
    }
    lck.unlock_shared();
    if (sort_key) {
	ranges::sort(rows, strless{}, &Row::key);
    } else {
	const auto bytime = [](const Row &a, const Row &b) {
	    return a.tot == b.tot ? stringless(a.key, b.key) : a.tot > b.tot;
	};

	if (rows.size() > top) {
	    ranges::partial_sort(rows, rows.begin() + (ptrdiff_t)top, bytime);
	    rows.resize(top);
	} else {
	    ranges::sort(rows, bytime);
	}
    }
    return rows;
}
