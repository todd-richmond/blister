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

#ifndef Config_h
#define Config_h

#include <charconv>
#include <unordered_map>
#include "Thread.h"

/*
 * The Config class is used to read either property (key = value) or
 * ini ([ section ]) style configuration files. Property files may have any
 * number of subsections delimited by '.'. Ini files are stored as property
 * strings by using the section as the key prefix. get() functions allow
 * fetches with default values and set() functions can modify existing values
 *
 * When reading configuration, a "prefix" value may be specified so multiple
 * programs can share a common config file. This works by pruning off the
 * prefix string so that shared libraries can use a common key substring.
 * "*" used as a key prefix enables all prefixes to share a single value
 *
 * key/value lines have a few extra features not found in many config readers
 *   1) value enclosed in "" or '' will keep leading and trailing spaces and
 *      '' will not be expanded.
 *   2) lines ending in \ will have their values continued on the next line
 *   3) ${key} or $(key) substrings will be recursively expanded during get(),
 *      falling back to environment variables
 *   4) lines beginning with # are comments
 *   5) lines beginning with #include will recursively include the filename arg
 *      relative to the including file
 *   6) key += val appends the value
 *   7) repeated keys are stored as "last read key wins"
 *
 * cksum = true: checksum() is the xor of a rapidhash of every key/value held
 * (including #include files), so it changes only when the effective contents
 * do: not for comments, line order, overridden duplicates or redundant set()s.
 * It is 0 when empty. clear() and non-append read() restart it
 *
 *   host = hostname
 *   prog1.key1 = value1
 *   prog2.key1 = " value2 "
 *   *.key2 = ${host}
 *
 *   config.read("common.cfg", "prog1");
 *   config.get("key1", "default");    // return app specific value of key1
 *   config.get("key2", "default");    // return app shared value of key2
 */

class BLISTER Config: nocopy {
public:
    explicit Config(const tchar *prestr = nullptr, bool cksum = false):
	pre(prestr ? prestr : T("")), ck(cksum) {}
    explicit Config(tistream &is, const tchar *prestr = nullptr, bool cksum =
	false): ck(cksum) {
	(void)read(is, prestr);
    }
    ~Config() { clear(); }

    friend tistream &operator >>(tistream &is, Config &cfg) {
	if (!cfg.read(is, nullptr, true))
	    is.setstate(ios::badbit);
	return is;
    }
    friend tostream &operator <<(tostream &os, const Config &cfg) {
	(void)cfg.write(os);
	return os;
    }

    bool iniformat(void) const {
	SpinRLocker lkr(lck);

	return ini;
    }
    tstring prefix(void) const {
	SpinRLocker lkr(lck);

	return pre;
    }

    Config &append(const tchar *key, const tchar *val, const tchar *sect =
	nullptr) {
	SpinWLocker lkr(lck);

	return set(key, tstrlen(key), val, tstrlen(val), sect, sect ?
	    tstrlen(sect) : 0, true);
    }
    strhash_t checksum(void) const {
	SpinRLocker lkr(lck);

	return sum;
    }
    void clear(void);
    void erase(const strkey &key, const tchar *sect = nullptr);
    bool exists(const strkey &key, const tchar *sect = nullptr) const {
	SpinRLocker lkr(lck);

	return getkv(key, sect) != nullptr;
    }
    tstring get(const strkey &key, const tchar *def = nullptr,
	const tchar *sect = nullptr) const {
	return getstr(key, def, sect);
    }
    tstring get(const strkey &key, const tstring &def,
	const tchar *sect = nullptr) const {
	return getstr(key, def.c_str(), sect);
    }
    tstring get(const strkey &key, const tstring &def, const tstring &sect)
	const {
	return getstr(key, def.c_str(), sect.c_str());
    }
    template<typename T> requires is_arithmetic_v<T>
    __forceinline T get(const strkey &k, T def, const tchar *sect = nullptr)
	const {
	if constexpr (is_same_v<T, bool>)
	    return get_num(k, def, sect, tobool);
	else if constexpr (is_same_v<T, tchar>)
	    return get_num(k, def, sect, [def](const tchar *s, size_t len) {
		return len ? s[0] : def;
	    });
	else if constexpr (is_floating_point_v<T>)
	    return get_num(k, def, sect, [](const tchar *s, size_t) {
		return atod<T>(s);
	    });
	else if constexpr (is_signed_v<T>)
	    return get_num(k, def, sect, atoin<T>);
	else
	    return get_num(k, def, sect, atoun<T>);
    }
    void prefix(const tchar *str) {
	SpinWLocker lkr(lck);

	pre = str ? str : T("");
    }
    bool read(tistream &is, const tchar *prestr = nullptr,
	bool append = false, ulong sz = 0) {
	return load(is, prestr, append, sz, {});
    }
    bool readunscoped(tistream &is) {
	return load(is, T(""), false, 0, {}, true);
    }
    template<typename T> requires is_arithmetic_v<T>
    Config &set(const tchar *key, T val, const tchar *sect = nullptr) {
	if constexpr (is_same_v<T, tchar>) {
	    SpinWLocker lkr(lck);

	    return set(key, tstrlen(key), &val, 1, sect, sect ?
		tstrlen(sect) : 0);
	} else {
	    char buf[64];
	    auto [ptr, ec] = to_chars(buf, buf + std::size(buf), val);

	    if (UNLIKELY(ec != errc{}))
		return *this;

	    size_t len = (size_t)(ptr - buf);
#ifdef _UNICODE
	    tchar tbuf[std::size(buf)];

	    for (size_t u = 0; u < len; ++u)
		tbuf[u] = (tchar)buf[u];
#else
	    const tchar *tbuf = buf;
#endif
	    SpinWLocker lkr(lck);

	    // cppcheck-suppress uninitvar
	    return set(key, tstrlen(key), tbuf, len, sect, sect ? tstrlen(sect) :
		0);
	}
    }
    Config &set(const tchar *key, const tchar *val, const tchar *sect =
	nullptr) {
	SpinWLocker lkr(lck);

	// cppcheck-suppress nullPointer
	return set(key, tstrlen(key), val, tstrlen(val), sect, sect ?
	    tstrlen(sect) : 0);
    }
    Config &set(const tchar *key, const bool val, const tchar *sect = nullptr) {
	return set(key, val ? T("t") : T("f"), sect);
    }
    Config &set(tstring_view key, tstring_view val, tstring_view sect = {}) {
	SpinWLocker lkr(lck);

	return set(key.data(), key.size(), val.data(), val.size(),
	    sect.data(), sect.size());
    }
    // key, val pairs followed by an optional section
    template<typename... A> requires (is_convertible_v<A, const tchar *> &&
	...)
    Config &setv(const tchar *key, const tchar *val, A... args) {
	const tchar *argv[] = { key, val, args... };
	constexpr size_t argc = std::size(argv);
	const tchar *sect = argc & 1 ? argv[argc - 1] : nullptr;
	size_t slen = sect ? tstrlen(sect) : 0;
	SpinWLocker lkr(lck);

	for (size_t u = 0; u + 1 < argc; u += 2)
	    set(argv[u], tstrlen(argv[u]), argv[u + 1], tstrlen(argv[u + 1]),
		sect, slen);
	return *this;
    }
    bool write(tostream &os) const { return write(os, iniformat()); }
    bool write(tostream &os, bool ini) const;
    void lock(void) { lck.lock(); }
    void unlock(void) { lck.unlock(); }

protected:
    // dir resolves relative #include paths
    bool load(tistream &is, const tchar *prestr, bool append, ulong sz,
	tstring_view dir);
    bool load(tistream &is, const tchar *prestr, bool append, ulong sz,
	tstring_view dir, bool unscoped);
    static tstring_view dirname(tstring_view path) {
	auto pos = path.find_last_of(T("/\\"));

	return pos == path.npos ? tstring_view{} : path.substr(0, pos + 1);
    }
    static bool open_file(const tstring &file, tifstream &is,
	unique_ptr<tchar[]> &fbuf, ulong &sz);

private:
    // key is stored after val
    class KV {
    public:
	uint vlen, order, slen;
	bool expand;
	tchar quote;
	tchar val[];

	const tchar *key(void) const { return val + vlen + 1; }
    };

    struct keyless {
	static bool operator ()(const tchar *a, const tchar *b) {
	    const tchar *ap = tstrchr(a, '.');
	    const tchar *bp = tstrchr(b, '.');

	    if (!ap != !bp)
		return !ap;
	    return stringless(a, b);
	}
    };

    using kvmap = unordered_map<const tchar *, KV *, strhash, streq>;

    static constexpr uint KEYSZ = 256;

    kvmap amap;
    mutable SpinRWLock lck;
    tstring pre;
    strhash_t sum = 0;
    const bool ck;
    bool ini = false;
    uint order = 0;		// nonzero while retaining literal key order

    void clear_locked(void);
    void expandkv(const KV *kv, tstring &val) const;
    void reserve(ulong sz) { amap.reserve(amap.size() + sz / 64); }
    kvmap::const_iterator findkv(const strkey &key, const tchar *sect) const;
    const KV *getkv(const strkey &key, const tchar *sect) const {
	auto it = findkv(key, sect);

	return it == amap.end() ? nullptr : it->second;
    }
    tstring getstr(const strkey &key, const tchar *def, const tchar *sect)
	const;
    template<typename T, typename F>
    __forceinline T get_num(const strkey &key, T def, const tchar *sect, F conv)
	const {
	SpinRLocker lkr(lck);
	const KV *kv = getkv(key, sect);

	if (LIKELY(kv)) {
	    if (LIKELY(!kv->expand))
		return (T)conv(kv->val, kv->vlen);
	    tstring s;
	    expandkv(kv, s);
	    return (T)conv(s.c_str(), s.size());
	}
	return def;
    }
    bool parse(tistream &is, tstring_view dir, bool unscoped, uint depth = 0);
    Config &set(const tchar *key, size_t klen, const tchar *val, size_t vlen,
	const tchar *sect, size_t slen, bool append = false);
    static void delkv(const KV *kv) { delete [] (const char *)kv; }
    static strhash_t kvhash(const KV *kv);
    static KV *newkv(const tchar *key, size_t klen, const tchar *val, size_t
	vlen);
    static tstring_view joinkey(tchar (&buf)[KEYSZ], tstring &str, const tchar
	*sect, size_t slen, const tchar *key, size_t klen);
    static bool tobool(const tchar *s, size_t) {
	const tchar c = (tchar)(*s | 0x20);

	return c == 't' || c == 'y' || *s == '1';
    }
    static void trim(tstring_view &str);
};

class BLISTER ConfigFile: public Config {
public:
    using Config::Config;
    explicit ConfigFile(const tchar *file = nullptr, const tchar *_pre =
	nullptr, bool cksum = false);

    using Config::read;
    bool read(const tchar *file = nullptr, const tchar *_pre = nullptr,
	bool append = false);
    using Config::readunscoped;
    bool readunscoped(const tchar *file);
    using Config::write;
    bool write(void) const { return write(nullptr, iniformat()); }
    bool write(const tchar *file, bool ini = false) const;

private:
    tstring path;
};

#endif // Config_h
