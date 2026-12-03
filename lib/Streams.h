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

#ifndef Streams_h
#define Streams_h

#include <algorithm>
#include <charconv>
#include <climits>
#include <limits>
#include <memory>
#include <sstream>
#include <type_traits>

// NOLINTBEGIN(misc-multiple-inheritance)

/*
 * streambuf that reads directly into user buffers and coalesces writes with
 * writev. Get and put share one buffer: consume all input before writing
 */
template<class C>
class BLISTER_TEMPLATE faststreambuf: public streambuf, private nocopy {
public:
    explicit faststreambuf(streamsize sz = 4096, char *p = nullptr) {
	faststreambuf::setbuf(p, sz);
    }
    explicit faststreambuf(const C &c, streamsize sz = 4096, char *p = nullptr):
	fd(&c) {
	faststreambuf::setbuf(p, sz);
    }
    ~faststreambuf() override { faststreambuf::sync(); }

    void attach(const C &c) { fd = &c; }
    string_view avail(void) const {
	return { gptr(), (size_t)(egptr() - gptr()) };
    }
    void consume(size_t n) { gbump((int)n); }
    // append ready input: >0 read, 0 none ready, <0 buffer full, error or EOF
    int fill(void) {
	const char *gp = gptr();
	const streamsize left = egptr() - gp;
	int in;

	if (left >= bufsz || UNLIKELY(sync()))	// sync: output shares buf
	    return -1;
	memmove(buf, gp, (size_t)left);
	in = fd->read(buf + left, chunk(bufsz - left));
	setg(buf, buf, buf + left + max(in, 0));
	return in;
    }
    const char *str(void) const { return buf; }
    // cppcheck-suppress nullPointer
    void str(char *p, streamsize sz) { setbuf(p, sz); }
    streamsize read(void *in, streamsize sz) {
	return xsgetn((char *)in, sz);
    }
    template<class T> requires is_trivially_copyable_v<T>
    streamsize read(T &t) { return read(&t, sizeof (t)); }
    streamsize write(const void *in, streamsize sz) {
	return xsputn((const char *)in, sz);
    }
    template<class T> requires is_trivially_copyable_v<T>
    streamsize write(const T &t) { return write(&t, sizeof (t)); }

    void reset(void) {
	setg(buf, buf, buf);
	setp(buf, buf + bufsz);
    }
    streambuf *setbuf(char *p, streamsize sz) override {
	if (p || !sz || !owned || bufsz < sz) {
	    owned.reset();
	    if (!p && sz) {
		owned = make_unique_for_overwrite<char[]>((size_t)sz);
		p = owned.get();
	    }
	    buf = p;
	}
	bufsz = sz;
	reset();
	return this;
    }

    int sync(void) override {
	if (pptr() == pbase())
	    return 0;
	drain(nullptr, 0);
	return pptr() == pbase() ? 0 : -1;
    }

    int_type underflow(void) override {
	const char *gp = gptr();

	if (LIKELY(gp && gp < egptr()))
	    return traits_type::to_int_type(*gp);
	if (UNLIKELY(sync()))
	    return traits_type::eof();
	if (UNLIKELY(!bufsz)) {
	    if (fd->read(&ubuf, 1) != 1)
		return traits_type::eof();
	    setg(&ubuf, &ubuf, &ubuf + 1);
	    return traits_type::to_int_type(ubuf);
	}

	int sz = fd->read(buf, chunk(bufsz));

	if (UNLIKELY(sz <= 0))
	    return traits_type::eof();
	setg(buf, buf, buf + sz);
	return traits_type::to_int_type(*buf);
    }

    int_type overflow(int_type i) override {
	if (traits_type::eq_int_type(i, traits_type::eof()))
	    return sync() ? traits_type::eof() : traits_type::not_eof(i);

	const char c = traits_type::to_char_type(i);

	return xsputn(&c, 1) == 1 ? i : traits_type::eof();
    }

    streamsize xsgetn(char *p, streamsize size) override {
	const char *gp = gptr();
	const char *eg = egptr();
	streamsize left = eg - gp;

	if (LIKELY(left >= size)) {
	    memcpy(p, gp, (size_t)size);
	    gbump((int)size);
	    return size;
	}
	if (UNLIKELY(sync()))
	    return 0;
	if (left > 0) {
	    memcpy(p, gp, (size_t)left);
	    p += left;
	}

	streamsize sz = size - left;

	setg(buf, buf, buf);
	if (sz >= bufsz || !bufsz) {		// read directly into user buf
	    while (sz) {
		int in = fd->read(p, chunk(sz));

		if (UNLIKELY(in <= 0))
		    return size - sz;
		p += in;
		sz -= in;
	    }
	} else {				// read into stream buf
	    while (sz) {
		int in = fd->read(buf, chunk(bufsz));

		if (UNLIKELY(in <= 0))
		    return size - sz;
		if (in < sz) {
		    memcpy(p, buf, (size_t)in);
		    p += in;
		    sz -= in;
		} else {
		    memcpy(p, buf, (size_t)sz);
		    setg(buf, buf + sz, buf + in);
		    break;
		}
	    }
	}
	return size;
    }

    streamsize xsputn(const char *p, streamsize sz) override {
	streamsize left = epptr() - pptr();

	if (LIKELY(sz <= left)) {
	    if (LIKELY(sz > 0)) {
		memcpy(pptr(), p, (size_t)sz);
		pbump((int)sz);
	    }
	    return sz;
	}
	return drain(p, sz);
    }

private:
    static uint chunk(streamsize n) {
	return (uint)min<streamsize>(n, INT_MAX);
    }

    // write put area then p[0,n) retrying; buffer any unwritten tail that fits
    streamsize drain(const char *p, streamsize n) {
	char *pb = pbase();
	streamsize used = pptr() - pb;
	streamsize done = 0;

	while (done < used + n) {
	    ssize_t out;

	    if (done >= used) {
		out = fd->write(p + (done - used), chunk(n - (done - used)));
	    } else if (!n) {
		out = fd->write(pb + done, chunk(used - done));
	    } else {
		iovec iov[2]{};

		iov[0].iov_base = pb + done;
		iov[0].iov_len = (iovlen_t)(used - done);
		iov[1].iov_base = (char *)p;		// NOSONAR
		iov[1].iov_len = (iovlen_t)chunk(n);
		out = fd->writev(iov, 2);
	    }
	    if (out <= 0)
		break;
	    done += out;
	}

	streamsize pending = done < used ? used - done : 0;

	if (pending && done)
	    memmove(pb, pb + done, (size_t)pending);
	setp(pb, pb + bufsz);
	pbump((int)pending);

	streamsize sent = done > used ? done - used : 0;
	streamsize rest = n - sent;

	if (n && rest > 0 && rest <= bufsz - pending) {
	    memcpy(pptr(), p + sent, (size_t)rest);
	    pbump((int)rest);
	    return n;
	}
	return sent;
    }

    char *buf = nullptr;
    streamsize bufsz = 0;
    const C *fd = nullptr;
    unique_ptr<char[]> owned;
    char ubuf = 0;
};

template<typename T>
inline constexpr bool is_char_type_v = is_same_v<T, char> ||
    is_same_v<T, signed char> || is_same_v<T, unsigned char> ||
    is_same_v<T, wchar_t> || is_same_v<T, char8_t> ||
    is_same_v<T, char16_t> || is_same_v<T, char32_t>;

/*
 * fast portable string stream; avoids MSVC sstream::seekp() memory leaks.
 * operator << takes the write() fast path for chars, integers, floats and
 * strings unless the stream has non-default format flags, width, precision,
 * tie or error state. Assumes the classic locale (no digit grouping)
 */
template<class C>
class bufferstream: public basic_ostream<C> {
public:
    bufferstream(): basic_ostream<C>(&sb) {}

    streamsize pcount(void) const { return sb.pcount(); }
    streamsize size(void) const { return pcount(); }
    const C *str(void) const { return sb.buffer(); }
    void str(basic_string_view<C> sv) { sb.assign(sv); }
    basic_string_view<C> view(void) const { return sb.view(); }
    C back(void) const { return sb.back(); }

    void reset(void) {
	sb.reset();
	if (UNLIKELY(!plain() || this->precision() != 6)) {
	    this->clear();
	    this->flags(ios_base::skipws | ios_base::dec);
	    this->width(0);
	    this->precision(6);
	    this->tie(nullptr);
	}
    }
    bufferstream &write(C c) { sb.write(c); return *this; }
    bufferstream &write(bool b) {
	sb.write(b ? C('t') : C('f'));
	return *this;
    }
    bufferstream &put(C c) { sb.write(c); return *this; }
    bufferstream &write(const C *s, streamsize n) {
	sb.write(s, n);
	return *this;
    }
    template<typename T>
    __forceinline bufferstream &operator <<(T &&val) {
	using U = remove_cvref_t<T>;

	if constexpr (is_same_v<U, C> || (is_integral_v<U> &&
	    !is_same_v<U, bool> && !is_char_type_v<U>) ||
	    is_floating_point_v<U> ||
	    is_convertible_v<const U &, basic_string_view<C>>) {
	    if constexpr (is_pointer_v<U>) {
		if (UNLIKELY(!val)) {
		    this->setstate(ios_base::badbit);
		    return *this;
		}
	    }
	    if (LIKELY(plain() && (!is_floating_point_v<U> ||
		this->precision() == 6)))
		return write(val);
	}
	static_cast<basic_ostream<C> &>(*this) << std::forward<T>(val);
	return *this;
    }
    bufferstream &operator <<(basic_ostream<C> &(*pf)(basic_ostream<C> &)) {
	pf(*this);
	return *this;
    }
    bufferstream &operator <<(basic_ios<C> &(*pf)(basic_ios<C> &)) {
	pf(*this);
	return *this;
    }
    bufferstream &operator <<(ios_base &(*pf)(ios_base &)) {
	pf(*this);
	return *this;
    }
    template<typename T>
    __forceinline bufferstream &write(const T &val) {
	if constexpr (is_same_v<T, char> || is_same_v<T, wchar_t> ||
	    is_same_v<T, char8_t> || is_same_v<T, char16_t> ||
	    is_same_v<T, char32_t>) {
	    write((C)val);
	} else if constexpr (is_integral_v<T>) {
	    if constexpr (is_same_v<C, char> || is_same_v<C, wchar_t>) {
		sb.template format<numeric_limits<T>::digits10 + 2>(
		    [val](C *b, C *e) { return to_chars(b, e, val).ptr; });
	    } else {
		char nbuf[numeric_limits<T>::digits10 + 2];
		C buf[std::size(nbuf)];
		auto end = to_chars(nbuf, nbuf + std::size(nbuf), val).ptr;
		streamsize n = end - nbuf;

		if (n <= 0)
		    return *this;
		for (streamsize i = 0; i < n; ++i)
		    buf[i] = (C)(uchar)nbuf[i];
		write(buf, n);
	    }
	} else if constexpr (is_floating_point_v<T>) {
	    if constexpr (is_same_v<C, char> || is_same_v<C, wchar_t>) {
		// %.6g like ostream; always fits
		sb.template format<40>([val](C *b, C *e) {
		    return to_chars(b, e, val, chars_format::general, 6).ptr;
		});
	    } else {
		char nbuf[40];
		C buf[std::size(nbuf)];
		auto end = to_chars(nbuf, nbuf + std::size(nbuf), val,
		    chars_format::general, 6).ptr;
		streamsize n = end - nbuf;

		if (n <= 0)
		    return *this;
		for (streamsize i = 0; i < n; ++i)
		    buf[i] = (C)(uchar)nbuf[i];
		write(buf, n);
	    }
	} else if constexpr (is_enum_v<T>) {
	    write((underlying_type_t<T>)val);
	} else if constexpr (is_convertible_v<const T &,
	    basic_string_view<C>>) {
	    const basic_string_view<C> sv(val);

	    write(sv.data(), (streamsize)sv.size());
	} else {
	    *this << val;
	}
	return *this;
    }
    // write() each argument in order: chars, numbers, strings
    template<typename... Args>
    __forceinline bufferstream &writev(const Args &...args) {
	(write(args), ...);
	return *this;
    }

private:
    bool plain(void) const {
	return this->flags() == (ios_base::skipws | ios_base::dec) &&
	    !this->width() && this->good() && !this->tie();
    }

    class bufferbuf: public basic_stringbuf<C> {
    public:
	explicit bufferbuf(ios::openmode m): basic_stringbuf<C>(m) {}

	void assign(basic_string_view<C> sv) {
	    const streamsize n = (streamsize)sv.size();
	    C *base = basic_stringbuf<C>::pbase();
	    const streamsize cap = basic_stringbuf<C>::epptr() - base;

	    if (n <= cap) {
		if (n)
		    memmove(base, sv.data(), (size_t)n * sizeof (C));
		basic_stringbuf<C>::setp(base, base + cap);
		basic_stringbuf<C>::pbump((int)n);
	    } else {
		reset();
		write(sv.data(), n);
	    }
	}
	streamsize pcount(void) const {
	    return basic_stringbuf<C>::pptr() - basic_stringbuf<C>::pbase();
	}
	const C *buffer(void) {
	    C *pp = basic_stringbuf<C>::pptr();

	    if (UNLIKELY(pp == basic_stringbuf<C>::epptr())) {
		basic_stringbuf<C>::sputc(C());
		basic_stringbuf<C>::pbump(-1);
		pp = basic_stringbuf<C>::pptr();
	    }
	    *pp = C();
	    return basic_stringbuf<C>::pbase();
	}
	C back(void) const {
	    return pcount() ? *(basic_stringbuf<C>::pptr() - 1) : C();
	}
	// f(first, last) formats in place, skipping a copy, and returns the end
	template<size_t N, class F>
	__forceinline void format(F f) {
	    C *pp = basic_stringbuf<C>::pptr();
	    C *ep = basic_stringbuf<C>::epptr();

	    if (LIKELY((streamsize)N < ep - pp)) {
		basic_stringbuf<C>::pbump((int)(f(pp, ep) - pp));
	    } else {
		C buf[N];

		// cppcheck-suppress uninitvar
		write(buf, f(buf, buf + N) - buf);
	    }
	}
	basic_string_view<C> view(void) const {
	    return { basic_stringbuf<C>::pbase(), (size_t)pcount() };
	}
	void reset(void) {
	    basic_stringbuf<C>::setp(basic_stringbuf<C>::pbase(),
		basic_stringbuf<C>::epptr());
	}
	void write(C c) {
	    C *pp = basic_stringbuf<C>::pptr();

	    if (LIKELY(pp < basic_stringbuf<C>::epptr())) {
		*pp = c;
		basic_stringbuf<C>::pbump(1);
	    } else {
		basic_stringbuf<C>::sputc(c);
	    }
	}
	void write(const C *s, streamsize n) {
	    C *pp = basic_stringbuf<C>::pptr();

	    // strict: pp is null with no put area
	    if (LIKELY(n < basic_stringbuf<C>::epptr() - pp)) {
		memcpy(pp, s, (size_t)n * sizeof (C));
		basic_stringbuf<C>::pbump((int)n);
	    } else {
		basic_stringbuf<C>::sputn(s, n);
	    }
	}
    };

    mutable bufferbuf sb{ios::out};   // NOSONAR
};

using tbufferstream = bufferstream<tchar>;

class BLISTER memstream: public istream {
public:
    memstream(const void *data, streamsize sz): istream(&mb), mb(data, sz) {}

private:
    class BLISTER membuf: public streambuf, private nocopy {
    public:
	explicit membuf(const void *data, streamsize sz):
	    begin((char *)data), last(begin + sz) {	// NOSONAR
	    setg(begin, begin, last);
	}

    private:
	pos_type seekoff(off_type off, ios_base::seekdir dir,
	    ios_base::openmode mode) override {
	    if (!(mode & ios_base::in))
		return -1;

	    off_type base = dir == ios_base::beg ? 0 : dir == ios_base::cur ?
		gptr() - begin : last - begin;
	    off_type pos = base + off;

	    if (pos < 0 || pos > last - begin)
		return -1;
	    setg(begin, begin + pos, last);
	    return pos;
	}
	pos_type seekpos(pos_type pos, ios_base::openmode mode) override {
	    return seekoff(off_type(pos), ios_base::beg, mode);
	}

	char *begin, *last;
    };

    membuf mb;
};

// byte sink stream that ignores all writes
class BLISTER nullstream: public basic_ostream<tchar> {
public:
    nullstream(): basic_ostream<tchar>(&nb) {}

    nullstream &put(tchar) { return *this; }
    nullstream &write(const tchar *, streamsize) { return *this; }
    // arithmetic and string args need no formatting, length or sentry
    template<typename T>
    __forceinline nullstream &operator <<(T &&val) {
	using U = remove_cvref_t<T>;

	if constexpr (!is_arithmetic_v<U> &&
	    !is_convertible_v<const U &, tstring_view>)
	    static_cast<basic_ostream<tchar> &>(*this) << std::forward<T>(val);
	return *this;
    }
    nullstream &operator <<(tostream &(*pf)(tostream &)) {
	pf(*this);
	return *this;
    }
    nullstream &operator <<(basic_ios<tchar> &(*pf)(basic_ios<tchar> &)) {
	pf(*this);
	return *this;
    }
    nullstream &operator <<(ios_base &(*pf)(ios_base &)) {
	pf(*this);
	return *this;
    }

private:
    class null_buffer: public basic_streambuf<tchar> {
    protected:
	streamsize xsputn(const tchar *, streamsize n) override { return n; }
	int_type overflow(int_type c) override {
	    return traits_type::not_eof(c);
	}
	pos_type seekoff(off_type, ios_base::seekdir, ios_base::openmode)
	    override { return -1; }
	pos_type seekpos(pos_type, ios_base::openmode) override { return -1; }
	int sync() override { return 0; }
    };

    null_buffer nb;
};

// NOLINTEND(misc-multiple-inheritance)

#endif // Streams_h
