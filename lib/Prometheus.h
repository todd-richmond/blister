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

#ifndef Prometheus_h
#define Prometheus_h

#include <algorithm>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>
#include "Thread.h"

class Config;
class Timing;

// literals are hashed and classified at compile time
class PrometheusStr: public string_view {
public:
    enum: uchar { Known = 1, Name = 2, Clean = 4 };

    template<size_t N>
    // cppcheck-suppress noExplicitConstructor
    consteval PrometheusStr(const char (&s)[N]): // NOSONAR: literal API
	string_view(strview(s)), hash(charhash(data(), size())),
	flags(classify(*this)) {}
    template<typename K> requires (!const_array<K> &&
	!same_as<remove_cvref_t<K>, PrometheusStr> &&
	is_convertible_v<K, string_view>)
    // cppcheck-suppress noExplicitConstructor
    // NOLINTNEXTLINE(runtime/explicit)
    constexpr PrometheusStr(K &&s): // NOSONAR: implicit string API
	string_view(std::forward<K>(s)) {}

    // Name: legacy label name; Clean: value needs no escaping
    static constexpr uchar classify(string_view s) {
	return (uchar)(Known | (legacy(s, false) ? Name : 0) |
	    (s.find_first_of("\"\\\n") == npos ? Clean : 0));
    }
    strhash_t key(void) const {
	return flags ? hash : charhash(data(), size());
    }
    static constexpr bool legacy(char c, bool metric) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '_' || (metric && c == ':');
    }
    static constexpr bool legacy(string_view n, bool metric) {
	return !n.empty() && !(n[0] >= '0' && n[0] <= '9') &&
	    ranges::all_of(n, [=](char c) { return legacy(c, metric); });
    }

    strhash_t hash = 0;
    uchar flags = 0;
};

struct PrometheusLabel {
    PrometheusStr name, value;
};

// {{"code", "2xx"}, {"path", p}}
struct PrometheusLabels: span<const PrometheusLabel> {
    constexpr PrometheusLabels() = default;
    // cppcheck-suppress noExplicitConstructor
    // NOLINTNEXTLINE(runtime/explicit)
    constexpr PrometheusLabels(initializer_list<PrometheusLabel> l):
	span(l.begin(), l.size()) {}
    using span::span;
};

// unit is appended to the name if missing
struct PrometheusFamily {
    PrometheusStr name;
    // NOLINTNEXTLINE(readability-redundant-member-init): missing-field-init
    string_view help = {}, unit = {};
};

/*
 * OpenMetrics 1.0 output. Calls for one family share its header;
 * histogram counts are per bucket, +Inf last. UTF-8 names are quoted unless
 * Accept requests another escaping, which underscores them
 */
class BLISTER PrometheusWriter: nocopy {
public:
    enum Type: uchar {
	Counter, Gauge, GaugeHistogram, Histogram, Info, StateSet, Summary
    };

    explicit PrometheusWriter(const char *accept);

    string_view contenttype(void) const {
	return utf8 ? "application/openmetrics-text; version=1.0.0; "
	    "charset=utf-8; escaping=allow-utf-8" :
	    "application/openmetrics-text; version=1.0.0; charset=utf-8; "
	    "escaping=underscores";
    }
    void counter(const PrometheusFamily &f, ullong val, PrometheusLabels
	labels = {});
    // keep only families with this family or sample name
    void filter(string_view n) { names.emplace_back(n); }
    const string &finish(void);
    void gauge(const PrometheusFamily &f, double val, PrometheusLabels labels =
	{});
    void gaugehistogram(const PrometheusFamily &f, span<const double> bounds,
	span<const uint64_t> counts, double sum, PrometheusLabels labels = {}) {
	buckets(f, GaugeHistogram, bounds, counts, sum, labels);
    }
    void histogram(const PrometheusFamily &f, span<const double> bounds,
	span<const uint64_t> counts, double sum, PrometheusLabels labels = {}) {
	buckets(f, Histogram, bounds, counts, sum, labels);
    }
    void info(const PrometheusFamily &f, PrometheusLabels labels);
    // default labels from prometheus.labels and prometheus.label.<name>
    void labels(const Config &cfg);
    // process_* CPU, memory, start time and descriptor metrics
    void process(void);
    void stateset(const PrometheusFamily &f,
	initializer_list<pair<string_view, bool>> states, PrometheusLabels
	labels = {});
    void summary(const PrometheusFamily &f, ullong count, double sum,
	PrometheusLabels labels = {});
    // keys with the most total time
    void timing(const Timing &t, size_t top);
    // set before serving; p must outlive the writers
    static void prefix(string_view p) { pfx = p; }

private:
    Type cur = Counter;
    vector<string> families;
    unordered_map<string, pair<size_t, Type>, strhash, equal_to<>>
	familyindex;
    string name;
    vector<string> names;
    bool quote = false, skip = false;
    string s;
    string *samples = nullptr;
    vector<pair<string, string>> tags;
    string tmp;			// keeps capacity across family() calls
    bool utf8;
    static string_view pfx;

    void buckets(const PrometheusFamily &f, Type type, span<const double>
	bounds, span<const uint64_t> counts, double sum, PrometheusLabels
	labels);
    static void escape(string &s, string_view val);
    void family(const PrometheusFamily &f, Type type);
    void labelname(string &str, string_view n) const;
    static void number(string &s, double val);
    template<class V> void sample(string_view suffix, PrometheusLabels labels,
	V val, PrometheusLabels extra = {});
    static string underscore(string_view n, bool metric);

    friend class PrometheusMetrics;
};

/*
 * Named series of one type, each split by optional labels. Series are found
 * by a hash of the name and labels, precomputed for literals
 */
class BLISTER PrometheusMetrics: nocopy {
public:
    // Prometheus default buckets
    static constexpr double DurationBounds[] = {
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10
    };

    // never freed, so a kept reference skips the per-update lookup
    class BLISTER Series: nocopy {
    public:
	// counter increment, gauge delta or distribution observation
	template<arithmetic T> void add(T val) {
	    if (type == PrometheusWriter::Counter) {
		if (!(val > 0))		// negative would wrap or lower it
		    return;
		if constexpr (floating_point<T>)
		    sum.fetch_add(val, memory_order_relaxed);
		else
		    count.fetch_add((uint64_t)val, memory_order_relaxed);
	    } else if (type == PrometheusWriter::Gauge) {
		sum.fetch_add((double)val, memory_order_relaxed);
	    } else {
		observe((double)val, true);
	    }
	}
	// adds seconds
	template<class R, class P> void add(chrono::duration<R, P> d) {
	    add(chrono::duration<double>(d).count());
	}
	void record(msec_t start) {
	    add(chrono::milliseconds(mticks() - start));
	}
	// gauges and gauge histograms
	void remove(arithmetic auto val) {
	    if (type == PrometheusWriter::Gauge)
		sum.fetch_sub((double)val, memory_order_relaxed);
	    else
		observe((double)val, false);
	}
	template<class R, class P> void remove(chrono::duration<R, P> d) {
	    remove(chrono::duration<double>(d).count());
	}
	// gauges only
	void set(arithmetic auto val) {
	    sum.store((double)val, memory_order_relaxed);
	}

    private:
	span<const double> bounds;
	unique_ptr<atomic<uint64_t>[]> buckets;
	atomic<uint64_t> count = 0;
	strhash_t hash = 0;
	vector<PrometheusLabel> labels;
	atomic<double> sum = 0;
	string text;
	PrometheusWriter::Type type = PrometheusWriter::Counter;

	void observe(double val, bool add);

	friend class PrometheusMetrics;
    };

    // default distribution bounds and unit
    explicit PrometheusMetrics(PrometheusWriter::Type t, span<const double>
	b = {}, string_view u = {}): defbounds(b), defunit(u), type(t) {}

    // numbers or chrono durations, which add seconds
    void add(const PrometheusStr &name, auto val, PrometheusLabels labels =
	{}) {
	series(name, labels).add(val);
    }
    // bounds only apply before the first update; empty unit keeps default
    void describe(const PrometheusFamily &f, span<const double> bounds = {});
    void record(const PrometheusStr &name, msec_t start, PrometheusLabels
	labels = {}) {
	series(name, labels).record(start);
    }
    void remove(const PrometheusStr &name, auto val, PrometheusLabels labels =
	{}) {
	series(name, labels).remove(val);
    }
    void report(PrometheusWriter &w) const;
    Series &series(const PrometheusStr &name, PrometheusLabels labels = {});
    void set(const PrometheusStr &name, arithmetic auto val, PrometheusLabels
	labels = {}) {
	series(name, labels).set(val);
    }
    // size="0-32Kb" style payload buckets
    static const PrometheusLabel &sizelabel(ullong size);

private:
    static constexpr uint CACHESIZE = 256;

    struct Family {
	vector<double> bounds;
	string help, name, unit;
	vector<const Series *> series;
    };

    // series are never freed so lookups skip the lock
    atomic<Series *> cache[CACHESIZE]{};
    span<const double> defbounds;
    string_view defunit;
    unordered_map<strhash_t, Family> fams;
    mutable SpinRWLock lck;
    unordered_map<strhash_t, Series> smap;
    PrometheusWriter::Type type;

    Family &family(const PrometheusStr &name);
};

/*
 * HTTP requests by status class, a duration histogram and body bytes as
 * <pfx>_requests, <pfx>_request_duration_seconds and <pfx>_*_body_size_bytes
 */
class BLISTER PrometheusHTTPStats: nocopy {
public:
    struct Entry {
	const PrometheusHTTPStats &stats;
	PrometheusLabels labels;
    };

    void clear(void);
    // sts 0: failed without a response
    void record(uint sts, usec_t elapsed, ullong reqsz, ullong ressz);
    void report(PrometheusWriter &w, string_view pfx, PrometheusLabels
	labels = {}) const {
	const Entry e{*this, labels};

	report(w, pfx, span(&e, 1));
    }
    // families stay contiguous across label sets
    static void report(PrometheusWriter &w, string_view pfx, span<const Entry>
	entries);

private:
    atomic<uint64_t> codes[5]{};
    atomic<usec_t> duration = 0;
    atomic<uint64_t> durations[std::size(PrometheusMetrics::DurationBounds) +
	1]{};
    atomic<uint64_t> errors = 0;
    atomic<ullong> reqbytes = 0, resbytes = 0;
};

// distributions default to seconds and DurationBounds
extern BLISTER PrometheusMetrics &cntrstats, &gaugestats, &gdstats, &sumstats,
   &tdstats;

#endif // Prometheus_h
