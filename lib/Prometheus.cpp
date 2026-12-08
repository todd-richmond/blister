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
#include "Config.h"
#include "Prometheus.h"
#include "Timing.h"

// UNIX loaders may try to construct static objects > 1 time
template<PrometheusWriter::Type T>
static PrometheusMetrics &registry(void) {
    static constexpr double MsecBounds[] = {
	5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000
    };
    static PrometheusMetrics metrics(T, T == PrometheusWriter::Histogram ||
	T == PrometheusWriter::GaugeHistogram ? span(MsecBounds) :
	span<const double>());

    return metrics;
}

PrometheusMetrics &cntrstats(registry<PrometheusWriter::Counter>());
PrometheusMetrics &gaugestats(registry<PrometheusWriter::Gauge>());
PrometheusMetrics &gdstats(registry<PrometheusWriter::GaugeHistogram>());
PrometheusMetrics &sumstats(registry<PrometheusWriter::Summary>());
PrometheusMetrics &tdstats(registry<PrometheusWriter::Histogram>());
string_view PrometheusWriter::pfx;

// Prometheus 3 defaults to allow-utf-8, as does a plain curl
PrometheusWriter::PrometheusWriter(const char *accept) {
    string_view a(accept ? accept : "");
    size_t pos = a.find("escaping=");

    utf8 = pos == a.npos || a.substr(pos + 9).starts_with("allow-utf-8");
}

void PrometheusWriter::counter(const PrometheusFamily &f, ullong val,
    PrometheusLabels labels) {
    family(f, Counter);
    sample("_total", labels, val);
}

template<class C>
void PrometheusWriter::buckets(Type type, span<const double> bounds,
    span<const C> counts, double sum, PrometheusLabels labels) {
    bool gauge = type == GaugeHistogram;
    uint64_t cnt = 0;
    string le;

    if (skip)
	return;
    for (size_t i = 0; i < counts.size(); ++i) {
	cnt += counts[i];
	le.clear();
	if (i < bounds.size())
	    number(le, bounds[i]);
	else
	    le = "+Inf";
	sample("_bucket", labels, cnt, {{"le", le}});
    }
    sample(gauge ? "_gcount" : "_count", labels, cnt);
    sample(gauge ? "_gsum" : "_sum", labels, sum);
}

void PrometheusWriter::escape(string &s, string_view val) {
    for (;;) {
	const size_t pos = val.find_first_of("\"\\\n");

	s += val.substr(0, pos);
	if (pos == val.npos)
	    break;
	const char c = val[pos];

	s += '\\';
	s += c == '\n' ? 'n' : c;
	val.remove_prefix(pos + 1);
    }
}

void PrometheusWriter::family(const PrometheusFamily &f, Type type) {
    static constexpr string_view types[] = {
	"counter", "gauge", "gaugehistogram", "histogram", "info", "stateset",
	"summary"
    };
    static constexpr string_view suffixes[] = {
	"_total", "", "", "", "_info", "", ""
    };
    string &n = tmp;
    const size_t ulen = f.unit.size();
    string qname;
    string_view sfx(suffixes[type]);

    (n = pfx) += f.name;
    if (!utf8 && !PrometheusStr::legacy(n, true))
	n = underscore(n, true);
    if (n.ends_with(sfx))
	n.resize(n.size() - sfx.size());
    if (ulen && !(n.ends_with(f.unit) && n.size() > ulen &&
	n[n.size() - ulen - 1] == '_'))
	(n += '_') += f.unit;
    if (n == name && type == cur)
	return;
    cur = type;
    name.swap(n);
    quote = utf8 && !PrometheusStr::legacy(name, true);
    skip = !names.empty() && ranges::none_of(names, [&](const string &m) {
	if (!m.starts_with(name))
	    return false;
	const string_view tail = string_view(m).substr(name.size());

	if (tail.empty() || tail == sfx)
	    return true;
	if (type == GaugeHistogram)
	    return tail == "_bucket" || tail == "_gcount" || tail == "_gsum";
	return ((type == Histogram || type == Summary) &&
	    (tail == "_count" || tail == "_sum")) ||
	    (type == Histogram && tail == "_bucket");
    });
    if (skip)
	return;

    auto [it, added] = familyindex.try_emplace(name, families.size());

    if (!added) {
	samples = &families[it->second];
	return;
    }
    samples = &families.emplace_back();

    auto out = back_inserter(*samples);

    if (quote) {
	qname = '"';
	escape(qname, name);
	qname += '"';
    } else {
	qname = name;
    }
    if (!f.help.empty())
	format_to(out, "# HELP {} {}\n", qname, f.help);
    format_to(out, "# TYPE {} {}\n", qname, types[type]);
    if (!f.unit.empty())
	format_to(out, "# UNIT {} {}\n", qname, f.unit);
}

const string &PrometheusWriter::finish(void) {
    size_t size = sizeof ("# EOF\n") - 1;

    for (const auto &f : families)
	size += f.size();
    s.clear();
    s.reserve(size);
    for (const auto &f : families)
	s += f;
    return s += "# EOF\n";
}

void PrometheusWriter::gauge(const PrometheusFamily &f, double val,
    PrometheusLabels labels) {
    family(f, Gauge);
    sample("", labels, val);
}

void PrometheusWriter::gaugehistogram(const PrometheusFamily &f,
    span<const double> bounds, span<const ulong> counts, double sum,
    PrometheusLabels labels) {
    family(f, GaugeHistogram);
    buckets(GaugeHistogram, bounds, counts, sum, labels);
}

void PrometheusWriter::histogram(const PrometheusFamily &f, span<const double>
    bounds, span<const ulong> counts, double sum, PrometheusLabels labels) {
    family(f, Histogram);
    buckets(Histogram, bounds, counts, sum, labels);
}

void PrometheusWriter::info(const PrometheusFamily &f, PrometheusLabels
    labels) {
    family(f, Info);
    sample("_info", labels, 1);
}

void PrometheusWriter::labelname(string &str, string_view n) const {
    if (PrometheusStr::legacy(n, false)) {
	str += n;
    } else if (utf8) {
	str += '"';
	escape(str, n);
	str += '"';
    } else {
	str += underscore(n, false);
    }
}

void PrometheusWriter::labels(const Config &cfg) {
    const tstring keys(cfg.get(T("prometheus.labels")));

    for (tstring_view v(keys); !v.empty(); ) {
	size_t comma = v.find(',');
	tstring_view n(v.substr(0, comma));
	tstring val;

	v = comma == v.npos ? tstring_view() : v.substr(comma + 1);
	n.remove_prefix(min(n.find_first_not_of(T(" \t")), n.size()));
	n = n.substr(0, n.find_last_not_of(T(" \t")) + 1);
	if (n.empty() || (val = cfg.get(tstring(T("prometheus.label.")) +=
	    n)).empty())
	    continue;
	string key(tstringtoastring(tstring(n))), text;

	if (!utf8 && !PrometheusStr::legacy(key, false))
	    key = underscore(key, false);
	if (ranges::find(tags, key, &pair<string, string>::first) != tags.end())
	    continue;
	labelname(text, key);
	text += "=\"";
	escape(text, tstringtoastring(val));
	text += '"';
	tags.emplace_back(std::move(key), std::move(text));
    }
}

void PrometheusWriter::number(string &s, double val) {
    size_t len = s.size();

    format_to(back_inserter(s), "{:.6f}", val);
    while (s.size() > len && s.back() == '0')
	s.pop_back();
    if (s.size() > len && s.back() == '.')
	s.pop_back();
}

void PrometheusWriter::putlabel(string &out, const PrometheusLabel &l) {
    if (l.name.flags & PrometheusStr::Name)
	out += l.name;
    else
	labelname(out, l.name);
    out += "=\"";
    if (l.value.flags & PrometheusStr::Clean)
	out += l.value;
    else
	escape(out, l.value);
    out += '"';
}

template<class V>
void PrometheusWriter::sample(string_view suffix, PrometheusLabels labels,
    V val, PrometheusLabels extra) {
    bool comma = false;
    const bool lbls = !tags.empty() || !labels.empty() || !extra.empty();
    const auto has = [this](PrometheusLabels ls, string_view key) {
	return ranges::any_of(ls, [this, key](const PrometheusLabel &l) {
	    if (!utf8 && !(l.name.flags & PrometheusStr::Name) &&
		!PrometheusStr::legacy(l.name, false))
		return underscore(l.name, false) == key;
	    return l.name == key;
	});
    };

    if (skip)
	return;

    string &buf = *samples;

    // a quoted name moves inside the braces
    if (quote) {
	buf += "{\"";
	escape(buf, name);
	buf += suffix;
	buf += lbls ? "\"," : "\"";
    } else {
	buf += name;
	buf += suffix;
	if (lbls)
	    buf += '{';
    }
    for (const auto &[key, text] : tags) {
	if (has(labels, key) || has(extra, key))
	    continue;
	if (comma)
	    buf += ',';
	comma = true;
	buf += text;
    }
    for (PrometheusLabels ls : {labels, extra}) {
	for (const PrometheusLabel &l : ls) {
	    if (comma)
		buf += ',';
	    comma = true;
	    putlabel(buf, l);
	}
    }
    if (quote || lbls)
	buf += '}';
    if constexpr (is_floating_point_v<V>) {
	// -ffast-math folds isnan/isinf to false
	auto bits = bit_cast<uint64_t>((double)val);

	if ((bits & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) {
	    buf += bits << 12 ? " NaN" : (int64_t)bits < 0 ? " -Inf" : " +Inf";
	} else {
	    buf += ' ';
	    number(buf, val);
	}
	buf += '\n';
    } else {
	format_to(back_inserter(buf), " {}\n", val);
    }
}

void PrometheusWriter::stateset(const PrometheusFamily &f,
    initializer_list<pair<string_view, bool>> states) {
    family(f, StateSet);
    for (const auto &[state, on] : states)
	sample("", {{name, state}}, on ? 1 : 0);
}

void PrometheusWriter::summary(const PrometheusFamily &f, ullong count,
    double sum, PrometheusLabels labels) {
    family(f, Summary);
    sample("_count", labels, count);
    sample("_sum", labels, sum);
}

void PrometheusWriter::timing(const Timing &t, size_t top) {
    static constexpr auto bounds = [] {
	array<double, std::size(Timing::Limits)> a{};

	for (size_t i = 0; i < a.size(); ++i)
	    a[i] = (double)Timing::Limits[i] / 1e6;
	return a;
    }();
    if (!top)
	return;
    const vector<Timing::Row> rows(t.snapshot(false, top));

    if (rows.empty())
	return;
    family({"timing", "Call durations", "seconds"}, Histogram);
    if (skip)
	return;
    for (const Timing::Row &row : rows) {
#ifdef UNICODE
	const string key(tstringtoastring(row.key));
#else
	const string_view key(row.key);
#endif

	buckets(Histogram, bounds, span<const uint64_t>(row.cnts),
	    (double)row.tot / 1e6, {{"key", key}});
    }
}

// one '_' per invalid UTF-8 character, as Prometheus escapes
string PrometheusWriter::underscore(string_view n, bool metric) {
    string r;

    if (n.empty() || (n[0] >= '0' && n[0] <= '9'))
	r += '_';
    for (char c : n) {
	if (((uchar)c & 0xc0) != 0x80)
	    r += PrometheusStr::legacy(c, metric) ? c : '_';
    }
    return r;
}

void PrometheusHTTPStats::clear(void) {
    for (auto &c : codes)
	c.store(0, memory_order_relaxed);
    for (auto &d : durations)
	d.store(0, memory_order_relaxed);
    duration.store(0, memory_order_relaxed);
    errors.store(0, memory_order_relaxed);
    reqbytes.store(0, memory_order_relaxed);
    resbytes.store(0, memory_order_relaxed);
}

void PrometheusHTTPStats::record(uint sts, usec_t elapsed, ullong reqsz,
    ullong ressz) {
    if (sts >= 100 && sts < 600)
	codes[sts / 100 - 1].fetch_add(1, memory_order_relaxed);
    else
	errors.fetch_add(1, memory_order_relaxed);
    durations[(size_t)(ranges::lower_bound(DurationBounds, (double)elapsed /
	1e6) - DurationBounds)].fetch_add(1, memory_order_relaxed);
    duration.fetch_add(elapsed, memory_order_relaxed);
    if (reqsz)
	reqbytes.fetch_add(reqsz, memory_order_relaxed);
    resbytes.fetch_add(ressz, memory_order_relaxed);
}

void PrometheusHTTPStats::report(PrometheusWriter &w, string_view pfx,
    span<const Entry> entries) {
    static constexpr PrometheusLabel codelabels[] = {
	{"code", "1xx"}, {"code", "2xx"}, {"code", "3xx"}, {"code", "4xx"},
	{"code", "5xx"}
    };
    static constexpr PrometheusLabel errlabel = {"error_type", "socket"};
    vector<PrometheusLabel> l;
    string n(pfx);
    const auto with = [&l](const Entry &e, const PrometheusLabel &extra) {
	l.assign(e.labels.begin(), e.labels.end());
	l.push_back(extra);
	return PrometheusLabels(l);
    };
    const auto name = [&n, pfx](string_view sfx) {
	n.resize(pfx.size());
	n += sfx;
    };

    name("_requests");
    for (const Entry &e : entries) {
	for (size_t i = 0; i < std::size(codelabels); ++i)
	    w.counter({n, "HTTP requests by status class"},
		e.stats.codes[i].load(memory_order_relaxed),
		with(e, codelabels[i]));
	if (const uint64_t errs = e.stats.errors.load(memory_order_relaxed))
	    w.counter({n, "HTTP requests by status class"}, errs,
		with(e, errlabel));
    }
    name("_request_duration");
    for (const Entry &e : entries) {
	array<uint64_t, std::size(DurationBounds) + 1> d;

	for (size_t i = 0; i < d.size(); ++i)
	    d[i] = e.stats.durations[i].load(memory_order_relaxed);
	w.family({n, "HTTP request duration", "seconds"},
	    PrometheusWriter::Histogram);
	w.buckets(PrometheusWriter::Histogram, DurationBounds,
	    span<const uint64_t>(d), (double)e.stats.duration.load(
	    memory_order_relaxed) / 1e6, e.labels);
    }
    name("_request_body_size");
    for (const Entry &e : entries)
	w.counter({n, "HTTP request body size", "bytes"},
	    e.stats.reqbytes.load(memory_order_relaxed), e.labels);
    name("_response_body_size");
    for (const Entry &e : entries)
	w.counter({n, "HTTP response body size", "bytes"},
	    e.stats.resbytes.load(memory_order_relaxed), e.labels);
}

void PrometheusMetrics::describe(const PrometheusFamily &f,
    span<const double> b) {
    FastSpinWLocker lkr(lck);
    Family &fam = family(f.name);

    if (!b.empty() && fam.series.empty())
	fam.bounds.assign(b.begin(), b.end());
    fam.help = f.help;
    fam.unit = f.unit;
}

PrometheusMetrics::Family &PrometheusMetrics::family(const PrometheusStr
    &name) {
    auto [it, added] = fams.try_emplace(name.key());
    Family &fam = it->second;

    if (added) {
	fam.bounds.assign(defbounds.begin(), defbounds.end());
	fam.name = name;
    }
    return fam;
}

void PrometheusMetrics::report(PrometheusWriter &w) const {
    FastSpinRLocker lkr(lck);
    vector<uint64_t> cnts;
    vector<const Family *> sorted;

    sorted.reserve(fams.size());
    for (const auto &[hash, fam] : fams) {
	if (!fam.series.empty())
	    sorted.push_back(&fam);
    }
    ranges::sort(sorted, {}, [](const Family *f) -> const string & {
	return f->name;
    });
    for (const Family *fam : sorted) {
	w.family({fam->name, fam->help, fam->unit}, type);
	if (w.skip)
	    continue;
	if (type == PrometheusWriter::Histogram ||
	    type == PrometheusWriter::GaugeHistogram)
	    cnts.resize(fam->bounds.size() + 1);
	for (const Series *ser : fam->series) {
	    const PrometheusLabels lbls(ser->labels.data(), ser->labels.size());
	    llong sum = (llong)ser->sum.load(memory_order_relaxed);

	    if (type == PrometheusWriter::Counter) {
		w.sample("_total", lbls, sum);
	    } else if (type == PrometheusWriter::Gauge) {
		w.sample("", lbls, sum);
	    } else if (type == PrometheusWriter::Summary) {
		w.sample("_count", lbls, ser->cnts[0].load(
		    memory_order_relaxed));
		w.sample("_sum", lbls, sum);
	    } else {
		for (size_t i = 0; i < cnts.size(); ++i)
		    cnts[i] = ser->cnts[i].load(memory_order_relaxed);
		w.buckets(type, fam->bounds, span<const uint64_t>(cnts),
		    (double)sum, lbls);
	    }
	}
    }
}

PrometheusMetrics::Series *PrometheusMetrics::series(const PrometheusStr
    &name, PrometheusLabels labels, strhash_t hash) {
    {
	FastSpinRLocker lkr(lck);

	if (auto it = smap.find(hash); it != smap.end())
	    return &it->second;
    }

    FastSpinWLocker lkr(lck);
    auto [it, added] = smap.try_emplace(hash);
    Series &ser = it->second;
    Family &fam = family(name);
    size_t len = 0;

    if (!added)
	return &ser;
    for (const PrometheusLabel &l : labels)
	len += l.name.size() + l.value.size();
    // reserved so the label views stay valid
    ser.text.reserve(len);
    for (const PrometheusLabel &l : labels) {
	size_t pos = ser.text.size();
	auto own = [&](size_t off, size_t n) {
	    PrometheusStr str(string_view(ser.text).substr(off, n));

	    str.hash = charhash(str.data(), str.size());
	    str.flags = PrometheusStr::classify(str);
	    return str;
	};

	ser.text += l.name;
	ser.text += l.value;
	ser.labels.emplace_back(own(pos, l.name.size()), own(pos +
	    l.name.size(), l.value.size()));
    }
    ser.cnts = make_unique<atomic<uint64_t>[]>(fam.bounds.size() + 1);
    ser.fam = &fam;
    ser.hash = hash;
    fam.series.push_back(&ser);
    return &ser;
}

const PrometheusLabel &PrometheusMetrics::sizelabel(ullong size) {
    static constexpr ullong limits[] = {
	0, 32ULL << 10, 128ULL << 10, 512ULL << 10, 2ULL << 20, 8ULL << 20,
	32ULL << 20, 128ULL << 20, 1ULL << 40
    };
    static constexpr PrometheusLabel labels[] = {
	{"size", "0"}, {"size", "0-32Kb"}, {"size", "32Kb-128Kb"},
	{"size", "128Kb-512Kb"}, {"size", "512Kb-2Mb"}, {"size", "2Mb-8Mb"},
	{"size", "8Mb-32Mb"}, {"size", "32Mb-128Mb"}, {"size", "128Mb-1Tb"},
	{"size", "infinite"}
    };

    return labels[ranges::lower_bound(limits, size) - limits];
}

void PrometheusMetrics::update(const PrometheusStr &name, llong val,
    PrometheusLabels labels, Op op) {
    strhash_t hash = name.key();
    Series *ser;

    for (const PrometheusLabel &l : labels)
	hash = rapidmix(hash ^ l.name.key(), l.value.key() ^ RAPID_SECRET0);
    ser = cache[hash & (CACHESIZE - 1)].load(memory_order_acquire);
    if (UNLIKELY(!ser || ser->hash != hash)) {
	ser = series(name, labels, hash);
	cache[hash & (CACHESIZE - 1)].store(ser, memory_order_release);
    }
    if (op == Set) {
	ser->sum.store((ullong)val, memory_order_relaxed);
    } else {
	ser->sum.fetch_add((ullong)(op == Add ? val : -val),
	    memory_order_relaxed);
	if (type == PrometheusWriter::Summary)
	    ser->cnts[0].fetch_add(1, memory_order_relaxed);
	else if (type == PrometheusWriter::Histogram ||
	    type == PrometheusWriter::GaugeHistogram)
	    ser->cnts[(size_t)(ranges::lower_bound(ser->fam->bounds,
		(double)val) - ser->fam->bounds.begin())].fetch_add(op == Add ?
		1 : (uint64_t)-1, memory_order_relaxed);
    }
}
