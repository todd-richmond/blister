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
#include <array>
#include <ranges>
#include "Log.h"
#include "SMTPClient.h"
#include "Thread.h"
#ifdef _WIN32
#include <bcrypt.h>
#elif defined(__APPLE__) || defined(__sun)
#include <sys/random.h>
#endif

#pragma warning(disable: 6328 6330)

static constexpr int CMD_NOREPLY = 0;
static constexpr size_t BDAT_CHUNK = 1 << 20;
static constexpr size_t MAX_REPLY_LINE = 1024;
static constexpr uint MAX_REPLY_LINES = 1000;

static constexpr char crlf[] = "\r\n";

static constexpr bool nonascii(tchar c) { return (tuchar)c > 0x7f; }

// AVX2 and NEON optimized base64 / uuencode / xxencode / high bit scanning
#ifdef __aarch64__
static inline uint8x16_t load16(const void *p) {
    return vld1q_u8((const uint8_t *)p);
}

// 4 bits per byte of a comparison result, first byte in the low bits
static inline uint64_t nibmask(uint8x16_t v) {
    return vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(
	vreinterpretq_u16_u8(v), 4)), 0);
}
#endif

static bool highbit8(const char *p, size_t n) {
    constexpr uint64_t mask = 0x8080808080808080ULL;

#ifdef __AVX2__
    if (n >= 32) {
	for (; n >= 128; p += 128, n -= 128) {
	    __m256i v = _mm256_or_si256(
		_mm256_or_si256(_mm256_loadu_si256((const __m256i *)p),
		_mm256_loadu_si256((const __m256i *)(p + 32))),
		_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p + 64)),
		_mm256_loadu_si256((const __m256i *)(p + 96))));

	    if (_mm256_movemask_epi8(v))
		return true;
	}
	for (; n >= 32; p += 32, n -= 32) {
	    if (_mm256_movemask_epi8(_mm256_loadu_si256((const __m256i *)p)))
		return true;
	}
	// final partial block - overlap the previous bytes rather than a loop
	return n && _mm256_movemask_epi8(_mm256_loadu_si256(
	    (const __m256i *)(p + n - 32)));
    }
#elif defined(__aarch64__)
    if (n >= 16) {
	for (; n >= 64; p += 64, n -= 64) {
	    uint8x16_t v = vorrq_u8(vorrq_u8(load16(p), load16(p + 16)),
		vorrq_u8(load16(p + 32), load16(p + 48)));

	    if (vmaxvq_u8(v) & 0x80)
		return true;
	}
	for (; n >= 16; p += 16, n -= 16) {
	    if (vmaxvq_u8(load16(p)) & 0x80)
		return true;
	}
	// final partial block - overlap the previous bytes rather than a loop
	return n && (vmaxvq_u8(load16(p + n - 16)) & 0x80);
    }
#endif
    for (; n >= 8; p += 8, n -= 8) {
	uint64_t v;

	memcpy(&v, p, 8);
	if (v & mask)
	    return true;
    }
    for (; n; ++p, --n) {
	if ((uchar)*p > 0x7f)
	    return true;
    }
    return false;
}

static bool highbit8(string_view s) { return highbit8(s.data(), s.size()); }

static bool highbit(tstring_view s) {
    if constexpr (sizeof (tchar) == 1)
	return highbit8(string_view((const char *)s.data(), s.size()));
    else
	return ranges::any_of(s, nonascii);
}

// base64, uuencode and xxencode characters for 12 bit values
enum Codec { B64, UU, XX };

struct Pair {
    char c[2];
};

template<Codec C> static constexpr char codecchar(uint v) {
    if (C == UU)
	return v ? (char)(' ' + v) : '`';
    if (C == XX)
	return (char)(v < 2 ? '+' + 2 * v : v < 12 ? '0' + v - 2 : v < 38 ?
	    'A' + v - 12 : 'a' + v - 38);
    return (char)(v < 26 ? 'A' + v : v < 52 ? 'a' + v - 26 : v < 62 ? '0' +
	v - 52 : v == 62 ? '+' : '/');
}

template<Codec C> static constexpr array<Pair, 4096> makepairs() {
    array<Pair, 4096> t {};

    for (uint i = 0; i < 4096; ++i)
	t[i] = { { codecchar<C>(i >> 6), codecchar<C>(i & 63) } };
    return t;
}

static constexpr auto b64pairs = makepairs<B64>();
static constexpr auto uupairs = makepairs<UU>();
static constexpr auto xxpairs = makepairs<XX>();

// character to 6 bit value, 0xff if invalid
template<Codec C> static constexpr array<uchar, 256> makevalues() {
    array<uchar, 256> t {};

    ranges::fill(t, (uchar)0xff);
    for (uint i = 0; i < 64; ++i)
	t[(uchar)codecchar<C>(i)] = (uchar)i;
    return t;
}

static constexpr auto b64values = makevalues<B64>();
static constexpr auto xxvalues = makevalues<XX>();

#ifdef __AVX2__
// 24 bytes to 32 characters
template<Codec C> static inline void encode24(const uchar *in,
    char *out) {
    __m256i v = _mm256_inserti128_si256(_mm256_castsi128_si256(
	_mm_loadu_si128((const __m128i *)in)),
	_mm_loadu_si128((const __m128i *)(in + 12)), 1);

    // six bit values
    v = _mm256_shuffle_epi8(v, _mm256_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6,
	8, 7, 10, 9, 11, 10, 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11,
	10));
    v = _mm256_or_si256(_mm256_mulhi_epu16(_mm256_and_si256(v,
	_mm256_set1_epi32(0x0fc0fc00)), _mm256_set1_epi32(0x04000040)),
	_mm256_mullo_epi16(_mm256_and_si256(v, _mm256_set1_epi32(0x003f03f0)),
	_mm256_set1_epi32(0x01000010)));
    if (C == UU) {
	v = _mm256_blendv_epi8(_mm256_add_epi8(v, _mm256_set1_epi8(' ')),
	    _mm256_set1_epi8('`'), _mm256_cmpeq_epi8(v,
	    _mm256_setzero_si256()));
    } else if (C == XX) {
	// offsets for 0, 1, 2-11, 12-37 and 38-63
	const __m256i shift = _mm256_setr_epi8('+', '-' - 1, '0' - 2, 'A' - 12,
	    'a' - 38, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, '+', '-' - 1, '0' - 2,
	    'A' - 12, 'a' - 38, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
	__m256i idx = _mm256_sub_epi8(_mm256_min_epu8(v, _mm256_set1_epi8(2)),
	    _mm256_cmpgt_epi8(v, _mm256_set1_epi8(11)));

	idx = _mm256_sub_epi8(idx, _mm256_cmpgt_epi8(v, _mm256_set1_epi8(37)));
	v = _mm256_add_epi8(v, _mm256_shuffle_epi8(shift, idx));
    } else {
	const __m256i shift = _mm256_setr_epi8('a' - 26, '0' - 52, '0' - 52,
	    '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52,
	    '0' - 52, '0' - 52, '+' - 62, '/' - 63, 'A', 0, 0, 'a' - 26,
	    '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52,
	    '0' - 52, '0' - 52, '0' - 52, '0' - 52, '+' - 62, '/' - 63, 'A',
	    0, 0);
	__m256i idx = _mm256_subs_epu8(v, _mm256_set1_epi8(51));

	idx = _mm256_or_si256(idx, _mm256_and_si256(_mm256_cmpgt_epi8(
	    _mm256_set1_epi8(26), v), _mm256_set1_epi8(13)));
	v = _mm256_add_epi8(v, _mm256_shuffle_epi8(shift, idx));
    }
    _mm256_storeu_si256((__m256i *)out, v);
}

#elif defined(__aarch64__)
// 12 bytes to 16 characters, reads 16 bytes
template<Codec C> static inline void encode12(const uchar *in, char *out) {
    static constexpr uchar order[16] = { 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7,
	10, 9, 11, 10 };
    static constexpr int16_t right[8] = { -10, -6, -10, -6, -10, -6, -10, -6 };
    static constexpr int16_t left[8] = { 4, 8, 4, 8, 4, 8, 4, 8 };
    uint16x8_t v = vreinterpretq_u16_u8(vqtbl1q_u8(load16(in),
	vld1q_u8(order)));

    // six bit values
    v = vorrq_u16(vshlq_u16(vandq_u16(v, vreinterpretq_u16_u32(
	vdupq_n_u32(0x0fc0fc00))), vld1q_s16(right)), vshlq_u16(vandq_u16(v,
	vreinterpretq_u16_u32(vdupq_n_u32(0x003f03f0))), vld1q_s16(left)));

    uint8x16_t b = vreinterpretq_u8_u16(v);

    if (C == UU) {
	b = vbslq_u8(vceqzq_u8(b), vdupq_n_u8('`'), vaddq_u8(b,
	    vdupq_n_u8(' ')));
    } else if (C == XX) {
	// offsets for 0, 1, 2-11, 12-37 and 38-63
	static constexpr char shift[16] = { '+', '-' - 1, '0' - 2, 'A' - 12,
	    'a' - 38 };
	uint8x16_t idx = vsubq_u8(vminq_u8(b, vdupq_n_u8(2)), vcgtq_u8(b,
	    vdupq_n_u8(11)));

	idx = vsubq_u8(idx, vcgtq_u8(b, vdupq_n_u8(37)));
	b = vaddq_u8(b, vqtbl1q_u8(load16(shift), idx));
    } else {
	static constexpr signed char shift[16] = { 'a' - 26, '0' - 52, '0' - 52,
	    '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52,
	    '0' - 52, '0' - 52, '+' - 62, '/' - 63, 'A', 0, 0 };
	uint8x16_t idx = vqsubq_u8(b, vdupq_n_u8(51));

	idx = vorrq_u8(idx, vandq_u8(vcltq_u8(b, vdupq_n_u8(26)),
	    vdupq_n_u8(13)));
	b = vaddq_u8(b, vqtbl1q_u8(load16(shift), idx));
    }
    vst1q_u8((uint8_t *)out, b);
}

// 24 bytes to 32 characters
template<Codec C> static inline void encode24(const uchar *in,
    char *out) {
    encode12<C>(in, out);
    encode12<C>(in + 12, out + 16);
}

#endif

// Encode into out which must have room for the result: UU and XX lines are
// prefixed with a length character, wrap adds a CRLF after every line
template<Codec C> static size_t encode(const uchar *in, size_t len, char *out,
    bool wrap) {
    // 76 character MIME lines; uuencode and xxencode lines hold 45 bytes
    constexpr size_t line = C == B64 ? 57 : 45;
    const auto &tab = C == UU ? uupairs : C == XX ? xxpairs : b64pairs;
    const char *start = out;
    const char pad = C == B64 ? '=' : codecchar<C>(0);

#if defined(__AVX2__) || defined(__aarch64__)
    // whole lines (or blocks without line breaks) of input
    if (!wrap) {
	for (; len >= 28; in += 24, out += 32, len -= 24)
	    encode24<C>(in, out);
    } else {
	// 24 byte blocks, the last overlapping the previous
	for (; len >= line + 4; in += line, len -= line) {
	    if (C != B64)
		*out++ = codecchar<C>(line);
	    for (size_t i = 0; i + 24 <= line; i += 24)
		encode24<C>(in + i, out + i / 3 * 4);
	    encode24<C>(in + line - 24, out + (line - 24) / 3 * 4);
	    out += line / 3 * 4;
	    *out++ = '\r';
	    *out++ = '\n';
	}
    }
#endif
    while (len) {
	size_t n = wrap ? min(len, line) : len;

	len -= n;
	if (C != B64)
	    *out++ = codecchar<C>((uint)n);
	for (; n >= 3; n -= 3, in += 3, out += 4) {
	    uint v = (uint)in[0] << 16 | (uint)in[1] << 8 | in[2];
	    const Pair &a = tab[v >> 12], &b = tab[v & 4095];

	    // byte stores merge; a fortified memcpy here is a libc call
	    out[0] = a.c[0];
	    out[1] = a.c[1];
	    out[2] = b.c[0];
	    out[3] = b.c[1];
	}
	if (n) {
	    uint v = (uint)in[0] << 16 | (n == 2 ? (uint)in[1] << 8 : 0);

	    in += n;
	    out[0] = tab[v >> 12].c[0];
	    out[1] = tab[v >> 12].c[1];
	    out[2] = n == 2 ? tab[v & 4095].c[0] : pad;
	    out[3] = pad;
	    out += 4;
	}
	if (wrap) {
	    *out++ = '\r';
	    *out++ = '\n';
	}
    }
    return (size_t)(out - start);
}

#if defined(__AVX2__) || defined(__aarch64__)
static constexpr ptrdiff_t STAGESZ = 512;

// shuffle indices gathering the bytes an 8 bit mask selects
static constexpr array<uint64_t, 256> packidx = [] {
    array<uint64_t, 256> t {};

    for (uint m = 0; m < 256; ++m) {
	uint n = 0;

	for (uint b = 0; b < 8; ++b) {
	    if (m >> b & 1)
		t[m] |= (uint64_t)b << (8 * n++);
	}
    }
    return t;
}();
#endif

#ifdef __AVX2__
typedef __m256i vec32;

static inline vec32 load32(const void *p) {
    return _mm256_loadu_si256((const __m256i *)p);
}

static inline void store32(void *p, vec32 v) {
    _mm256_storeu_si256((__m256i *)p, v);
}

static inline uint eq32(vec32 v, char c) {
    return (uint)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v,
	_mm256_set1_epi8(c)));
}

// nonzero bytes where v is not a base64 character
static inline __m256i b64bad(__m256i v) {
    // the nibbles of a valid character share no bit in these tables
    const __m256i lutlo = _mm256_setr_epi8(0x15, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b, 0x1b, 0x1a, 0x15, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
	0x1b, 0x1a);
    const __m256i luthi = _mm256_setr_epi8(0x10, 0x10, 0x01, 0x02, 0x04, 0x08,
	0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
	0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
	0x10, 0x10);
    const __m256i m2f = _mm256_set1_epi8(0x2f);
    const __m256i hi = _mm256_and_si256(_mm256_srli_epi32(v, 4), m2f);

    return _mm256_and_si256(_mm256_shuffle_epi8(lutlo, _mm256_and_si256(v,
	m2f)), _mm256_shuffle_epi8(luthi, hi));
}

static inline bool b64all(vec32 v) {
    const __m256i bad = b64bad(v);

    return _mm256_testz_si256(bad, bad);
}

// bit per base64 character in v
static inline uint b64valid(vec32 v) {
    return (uint)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b64bad(v),
	_mm256_setzero_si256()));
}

// 32 base64 characters to 24 bytes
static inline void b64decode32(vec32 v, uchar *out) {
    // the high nibble (adjusted for '/') selects the offset to the 6 bit value
    const __m256i roll = _mm256_setr_epi8(0, 16, 19, 4, -65, -65, -71, -71, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0,
	0, 0);
    const __m256i m2f = _mm256_set1_epi8(0x2f);
    const __m256i hi = _mm256_and_si256(_mm256_srli_epi32(v, 4), m2f);

    v = _mm256_add_epi8(v, _mm256_shuffle_epi8(roll, _mm256_add_epi8(
	_mm256_cmpeq_epi8(v, m2f), hi)));
    v = _mm256_maddubs_epi16(v, _mm256_set1_epi32(0x01400140));
    v = _mm256_madd_epi16(v, _mm256_set1_epi32(0x00011000));
    v = _mm256_shuffle_epi8(v, _mm256_setr_epi8(2, 1, 0, 6, 5, 4, 10, 9, 8, 14,
	13, 12, -1, -1, -1, -1, 2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1,
	-1, -1));
    v = _mm256_permutevar8x32_epi32(v, _mm256_setr_epi32(0, 1, 2, 4, 5, 6, -1,
	-1));
    _mm_storeu_si128((__m128i *)out, _mm256_castsi256_si128(v));
    _mm_storel_epi64((__m128i *)(out + 16), _mm256_extracti128_si256(v, 1));
}

// 4 bit values of the hex digits in v, ok where valid
static inline __m256i hexval(__m256i v, __m256i &ok) {
    const __m256i d = _mm256_sub_epi8(v, _mm256_set1_epi8('0'));
    const __m256i l = _mm256_sub_epi8(_mm256_or_si256(v, _mm256_set1_epi8(
	0x20)), _mm256_set1_epi8('a'));
    const __m256i dig = _mm256_cmpeq_epi8(_mm256_min_epu8(d,
	_mm256_set1_epi8(9)), d);

    ok = _mm256_or_si256(dig, _mm256_cmpeq_epi8(_mm256_min_epu8(l,
	_mm256_set1_epi8(5)), l));
    return _mm256_and_si256(_mm256_blendv_epi8(_mm256_add_epi8(l,
	_mm256_set1_epi8(10)), d, dig), _mm256_set1_epi8(15));
}

// bit per '=', CR or LF
static inline uint qpspecial(vec32 v) {
    return (uint)_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(v,
	_mm256_set1_epi8('=')), _mm256_or_si256(_mm256_cmpeq_epi8(v,
	_mm256_set1_epi8('\r')), _mm256_cmpeq_epi8(v, _mm256_set1_epi8(
	'\n')))));
}

// bit per character needing no quoted-printable encoding
static inline uint qpplain32(vec32 v) {
    const __m256i ok = _mm256_andnot_si256(_mm256_cmpeq_epi8(v,
	_mm256_set1_epi8('=')), _mm256_and_si256(_mm256_cmpgt_epi8(v,
	_mm256_set1_epi8(31)), _mm256_cmpgt_epi8(_mm256_set1_epi8(127), v)));

    return (uint)_mm256_movemask_epi8(_mm256_or_si256(ok, _mm256_cmpeq_epi8(v,
	_mm256_set1_epi8('\t'))));
}

// v at p with each '=' replaced by the byte its next two characters encode;
// stop has a bit per line break or '=' not followed by two hex digits
static inline vec32 qpdecode32(const uchar *p, vec32 v, uint &eq,
    uint &stop) {
    const __m256i e = _mm256_cmpeq_epi8(v, _mm256_set1_epi8('='));
    __m256i ok1, ok2;
    const __m256i hi = hexval(load32(p + 1), ok1);
    const __m256i lo = hexval(load32(p + 2), ok2);

    eq = (uint)_mm256_movemask_epi8(e);
    stop = (uint)_mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(
	_mm256_cmpeq_epi8(v, _mm256_set1_epi8('\r')), _mm256_cmpeq_epi8(v,
	_mm256_set1_epi8('\n'))), _mm256_andnot_si256(_mm256_and_si256(ok1,
	ok2), e)));
    return _mm256_blendv_epi8(v, _mm256_or_si256(_mm256_slli_epi16(hi, 4),
	lo), e);
}

// append the bytes of x selected by m to out, writing up to 8 bytes past them
static inline uchar *pack16(__m128i x, uint m, uchar *out) {
    const uint lo = m & 0xff, hi = m >> 8 & 0xff;

    x = _mm_shuffle_epi8(x, _mm_set_epi64x((long long)(packidx[hi] +
	0x0808080808080808ULL), (long long)packidx[lo]));
    _mm_storel_epi64((__m128i *)out, x);
    out += popcount(lo);
    _mm_storel_epi64((__m128i *)out, _mm_unpackhi_epi64(x, x));
    return out + popcount(hi);
}

static inline uchar *pack32(vec32 v, uint m, uchar *out) {
    return pack16(_mm256_extracti128_si256(v, 1), m >> 16, pack16(
	_mm256_castsi256_si128(v), m & 0xffff, out));
}
#elif defined(__aarch64__)
struct vec32 {
    uint8x16_t l, h;
};

static inline vec32 load32(const void *p) {
    return { load16(p), load16((const uchar *)p + 16) };
}

static inline void store32(void *p, vec32 v) {
    vst1q_u8((uint8_t *)p, v.l);
    vst1q_u8((uint8_t *)p + 16, v.h);
}

// bit per byte of two comparison results
static inline uint mask32(uint8x16_t l, uint8x16_t h) {
    static constexpr uchar bit[16] = { 1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4,
	8, 16, 32, 64, 128 };
    const uint8x16_t b = vld1q_u8(bit);
    uint8x16_t s = vpaddq_u8(vandq_u8(l, b), vandq_u8(h, b));

    s = vpaddq_u8(s, s);
    s = vpaddq_u8(s, s);
    return vgetq_lane_u32(vreinterpretq_u32_u8(s), 0);
}

static inline uint eq32(vec32 v, char c) {
    return mask32(vceqq_u8(v.l, vdupq_n_u8((uchar)c)), vceqq_u8(v.h,
	vdupq_n_u8((uchar)c)));
}

// 6 bit values of base64 characters, 0xff for anything else
static inline uint8x16_t b64six(uint8x16_t v) {
    const uint8x16_t s = vqtbx4q_u8(vdupq_n_u8(0xff), vld1q_u8_x4(
	b64values.data()), v);

    return vqtbx4q_u8(s, vld1q_u8_x4(b64values.data() + 64), vsubq_u8(v,
	vdupq_n_u8(64)));
}

static inline bool b64all(vec32 v) {
    return vmaxvq_u8(vmaxq_u8(b64six(v.l), b64six(v.h))) <= 63;
}

// bit per base64 character in v
static inline uint b64valid(vec32 v) {
    const uint8x16_t m = vdupq_n_u8(63);

    return mask32(vcleq_u8(b64six(v.l), m), vcleq_u8(b64six(v.h), m));
}

// 16 base64 characters to 12 bytes
static inline void b64decode16(uint8x16_t v, uchar *out) {
    static constexpr uchar order[16] = { 2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13,
	12, 255, 255, 255, 255 };
    // 6 bit pairs to 12 bits, then 12 bit pairs to 24
    uint16x8_t h = vreinterpretq_u16_u8(b64six(v));

    h = vsraq_n_u16(vshlq_n_u16(vandq_u16(h, vdupq_n_u16(0xff)), 6), h, 8);

    uint32x4_t q = vreinterpretq_u32_u16(h);

    q = vsraq_n_u32(vshlq_n_u32(vandq_u32(q, vdupq_n_u32(0xffff)), 12), q, 16);

    uint8x16_t r = vqtbl1q_u8(vreinterpretq_u8_u32(q), vld1q_u8(order));

    // overlapping stores; a fortified memcpy would be a libc call
    vst1_u8(out, vget_low_u8(r));
    vst1_u8(out + 4, vget_low_u8(vextq_u8(r, r, 4)));
}

static inline void b64decode32(vec32 v, uchar *out) {
    b64decode16(v.l, out);
    b64decode16(v.h, out + 12);
}

// 4 bit values of the hex digits in v, ok where valid
static inline uint8x16_t hexval(uint8x16_t v, uint8x16_t &ok) {
    const uint8x16_t d = vsubq_u8(v, vdupq_n_u8('0'));
    const uint8x16_t l = vsubq_u8(vorrq_u8(v, vdupq_n_u8(0x20)),
	vdupq_n_u8('a'));
    const uint8x16_t dig = vcltq_u8(d, vdupq_n_u8(10));

    ok = vorrq_u8(dig, vcltq_u8(l, vdupq_n_u8(6)));
    return vbslq_u8(dig, d, vaddq_u8(l, vdupq_n_u8(10)));
}

// bit per '=', CR or LF
static inline uint qpspecial(vec32 v) {
    const uint8x16_t eq = vdupq_n_u8('='), cr = vdupq_n_u8('\r');
    const uint8x16_t lf = vdupq_n_u8('\n');

    return mask32(vorrq_u8(vorrq_u8(vceqq_u8(v.l, eq), vceqq_u8(v.l, cr)),
	vceqq_u8(v.l, lf)), vorrq_u8(vorrq_u8(vceqq_u8(v.h, eq), vceqq_u8(v.h,
	cr)), vceqq_u8(v.h, lf)));
}

static inline uint8x16_t qpplain16(uint8x16_t v) {
    return vorrq_u8(vbicq_u8(vandq_u8(vcgeq_u8(v, vdupq_n_u8(32)), vcltq_u8(v,
	vdupq_n_u8(127))), vceqq_u8(v, vdupq_n_u8('='))), vceqq_u8(v,
	vdupq_n_u8('\t')));
}

// bit per character needing no quoted-printable encoding
static inline uint qpplain32(vec32 v) {
    return mask32(qpplain16(v.l), qpplain16(v.h));
}

static inline uint8x16_t qpdecode16(const uchar *p, uint8x16_t v,
    uint8x16_t &eq, uint8x16_t &stop) {
    uint8x16_t ok1, ok2;
    const uint8x16_t hi = hexval(load16(p + 1), ok1);
    const uint8x16_t lo = hexval(load16(p + 2), ok2);

    eq = vceqq_u8(v, vdupq_n_u8('='));
    stop = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('\r')), vceqq_u8(v,
	vdupq_n_u8('\n'))), vbicq_u8(eq, vandq_u8(ok1, ok2)));
    return vbslq_u8(eq, vsliq_n_u8(lo, hi, 4), v);
}

// v at p with each '=' replaced by the byte its next two characters encode;
// stop has a bit per line break or '=' not followed by two hex digits
static inline vec32 qpdecode32(const uchar *p, vec32 v, uint &eq,
    uint &stop) {
    uint8x16_t e0, e1, s0, s1;
    const vec32 d = { qpdecode16(p, v.l, e0, s0), qpdecode16(p + 16, v.h,
	e1, s1) };

    eq = mask32(e0, e1);
    stop = mask32(s0, s1);
    return d;
}

// append the bytes of x selected by m to out, writing up to 8 bytes past them
static inline uchar *pack16(uint8x16_t x, uint m, uchar *out) {
    const uint lo = m & 0xff, hi = m >> 8 & 0xff;

    vst1_u8(out, vqtbl1_u8(x, vcreate_u8(packidx[lo])));
    out += popcount(lo);
    vst1_u8(out, vqtbl1_u8(x, vcreate_u8(packidx[hi] +
	0x0808080808080808ULL)));
    return out + popcount(hi);
}

static inline uchar *pack32(vec32 v, uint m, uchar *out) {
    return pack16(v.h, m >> 16, pack16(v.l, m & 0xffff, out));
}
#endif

#if defined(__AVX2__) || defined(__aarch64__)
// len >= 32 characters, a multiple of 4, to bytes; false if any is invalid
static inline bool b64line(const uchar *in, uchar *out, size_t len) {
    vec32 v;
    size_t i = 0;

    for (; i + 32 <= len; i += 32) {
	v = load32(in + i);
	if (!b64all(v))
	    return false;
	b64decode32(v, out + i / 4 * 3);
    }
    if (i == len)
	return true;
    // the rest overlaps the previous block
    v = load32(in + len - 32);
    if (!b64all(v))
	return false;
    b64decode32(v, out + (len - 32) / 4 * 3);
    return true;
}
#endif

bool base64decode(const char *in, size_t sz, void *&out, size_t &outsz) {
    const uchar *p = (const uchar *)in;
    const uchar *end = p + sz;
    uchar *o = new uchar[sz * 3 / 4 + 8];
    const uchar *start = o;
    uint acc = 0, bits = 0;
    auto put = [&](uint v) {
	acc = acc << 6 | v;
	if ((bits += 6) == 24) {
	    o[0] = (uchar)(acc >> 16);
	    o[1] = (uchar)(acc >> 8);
	    o[2] = (uchar)acc;
	    o += 3;
	    acc = bits = 0;
	}
    };

    out = o;
    for (;;) {
	if (!bits) {
#if defined(__AVX2__) || defined(__aarch64__)
	    // valid characters around whitespace and junk are packed into
	    // stage, as in simdutf, until a '=' needs the scalar rules. Stage
	    // decodes in batches so its loads don't wait on the packing stores
	    alignas(32) uchar stage[STAGESZ + 64];
	    uchar *sp = stage;
	    const uchar *line = p;		// after the last line break
	    auto drain = [&] {
		const uchar *q = stage;

		for (; sp - q >= 32; q += 32, o += 24)
		    b64decode32(load32(q), o);
		store32(stage, load32(q));
		sp = stage + (sp - q);
	    };

	    while (end - p >= 32) {
		if (sp == stage) {
		    vec32 v;

		    while (end - p >= 32 && b64all(v = load32(p))) {
			b64decode32(v, o);
			p += 32;
			o += 24;
		    }
		    if (end - p < 32)
			break;
		}

		const vec32 v = load32(p);
		const uint ok = b64valid(v);

		if (ok == ~0U) {
		    store32(sp, v);
		    sp += 32;
		} else if (eq32(v, '=')) {
		    break;
		} else if (const uint n = (uint)countr_one(ok); sp == stage &&
		    !(n & 3)) {
		    // whole groups before a line break: decode them and skip
		    // the break, leaving later bytes junk for the next block
		    const uchar *brk = p + n;
		    const uint skip = ok >> n ? (uint)countr_zero(ok >> n) :
			32 - n;

		    if (n) {
			b64decode32(v, o);
			o += (size_t)n / 4 * 3;
		    }
		    const size_t len = (size_t)(brk - line);
		    const bool eol = (skip == 1 && *brk == '\n') || (skip ==
			2 && brk[0] == '\r' && brk[1] == '\n');

		    // lines like the last one advance by a constant instead of
		    // waiting for each block's classification
		    auto lines = [&](auto ll, auto el) {
			while ((size_t)(end - p) > ll + el && p[ll + el -
			    1] == '\n' && (el == 1 || p[ll] == '\r') &&
			    b64line(p, o, ll)) {
			    p += ll + el;
			    o += ll / 4 * 3;
			}
		    };
		    using L76 = integral_constant<size_t, 76>;

		    p = brk + skip;
		    // RFC 2045 MIME lines are inlined for constant offsets
		    if (eol && len >= 32 && !(len & 3)) {
			if (len == 76 && skip == 2)
			    lines(L76{}, integral_constant<size_t, 2>{});
			else if (len == 76)
			    lines(L76{}, integral_constant<size_t, 1>{});
			else
			    lines(len, (size_t)skip);
		    }
		    line = p;
		    continue;
		} else {
		    sp = pack32(v, ok, sp);
		}
		p += 32;
		if (sp - stage >= STAGESZ)
		    drain();
	    }
	    drain();
	    for (const uchar *q = stage; q < sp; ++q)
		put(b64values[*q]);
	}
	if (!bits) {
#endif
	    // whole groups of valid characters
	    while (end - p >= 4) {
		uint a = b64values[p[0]], b = b64values[p[1]];
		uint c = b64values[p[2]], d = b64values[p[3]];

		if ((a | b | c | d) > 63)
		    break;
		a = a << 18 | b << 12 | c << 6 | d;
		o[0] = (uchar)(a >> 16);
		o[1] = (uchar)(a >> 8);
		o[2] = (uchar)a;
		p += 4;
		o += 3;
	    }
	}
	if (p == end)
	    break;

	uint v = b64values[*p++];

	if (v <= 63)
	    put(v);
	// skip anything invalid like whitespace; only a pad that ends a group
	// ends the data, so a stray '=' is ignored
	else if (p[-1] == '=' && bits >= 12)
	    break;
    }
    // 12 bits is one byte and 18 bits is two bytes
    if (bits >= 12) {
	if (bits == 12) {
	    *o++ = (uchar)(acc >> 4);
	} else {
	    *o++ = (uchar)(acc >> 10);
	    *o++ = (uchar)(acc >> 2);
	}
    }
    outsz = (size_t)(o - start);
    *o = '\0';
    return true;
}

void base64encode(const void *in, size_t len, char *&out, size_t &outsz) {
    out = new char[(len + 2) / 3 * 4 + (len + 56) / 57 * 2 + 1];
    outsz = encode<B64>((const uchar *)in, len, out, true);
    out[outsz] = '\0';
}

// hex digit to 4 bit value, 0xff if invalid
static constexpr array<uchar, 256> hexvalues = [] {
    array<uchar, 256> t {};

    ranges::fill(t, (uchar)0xff);
    for (size_t i = 0; i < 10; ++i)
	t['0' + i] = (uchar)i;
    for (size_t i = 0; i < 6; ++i)
	t['A' + i] = t['a' + i] = (uchar)(10 + i);
    return t;
}();

// lenient quoted-printable decode: soft breaks are removed, unencoded
// whitespace before a hard break is dropped and invalid '=' escapes are kept
bool qpdecode(const char *in, size_t sz, void *&out, size_t &outsz) {
    const uchar *p = (const uchar *)in;
    const uchar *end = p + sz;
    uchar *o = new uchar[sz + 1];
    const uchar *start = o;
    // decoded whitespace that must not be removed
    const uchar *keep = o;

    out = o;
    while (p < end) {
#if defined(__AVX2__) || defined(__aarch64__)
	// plain characters and valid escapes, staying here across common breaks
	while (end - p >= 34) {
	    uint eq, stop;
	    vec32 v = load32(p);
	    const uint special = qpspecial(v);

	    // a constant advance doesn't wait for the block's classification
	    if (!special) {
		store32(o, v);
		p += 32;
		o += 32;
		continue;
	    } else if (const uint n = (uint)countr_zero(special); p[n] !=
		'=') {
		store32(o, v);
		p += n;
		o += n;
	    } else {
		v = qpdecode32(p, v, eq, stop);

		const uint before = ~stop & (stop - 1);
		const uint esc = eq & before;
		const uint len = (uint)countr_zero(stop);

		if (!esc) {
		    store32(o, v);
		    o += len;
		    p += len;
		} else {
		    // an escape in the last 2 bytes continues in the next block
		    const uint used = before & ~(esc << 1 | esc << 2);
		    const uchar *q = o;

		    o = pack32(v, used, o);
		    keep = q + popcount(used & ((2U << (31 -
			countl_zero(esc))) - 1));
		    p += len + (stop ? 0 : esc >> 30);
		}
		if (!stop)
		    continue;
	    }
	    if (*p == '=' && (p[1] == '\n' || (p[1] == '\r' && p[2] ==
		'\n'))) {
		p += p[1] == '\n' ? 2 : 3;
		keep = o;
	    } else if (const uint brk = *p == '\n' ? 1 : *p == '\r' && p[1] ==
		'\n' ? 2 : 0; brk && (o == keep || (o[-1] != ' ' && o[-1] !=
		'\t'))) {
		o[0] = p[0];
		o[1] = p[1];
		o += brk;
		p += brk;
	    } else {
		break;
	    }
	}
#endif
	// copy characters that need no decoding
	size_t n = 0, avail = (size_t)(end - p);

	for (; n < avail && p[n] != '=' && p[n] != '\r' && p[n] != '\n'; ++n)
	    o[n] = p[n];
	p += n;
	o += n;
	if (p == end)
	    break;

	uchar c = *p++;

	if (c == '=') {
	    uint h = end - p >= 2 ? hexvalues[p[0]] : 0xff;
	    uint l = h < 16 ? hexvalues[p[1]] : 0xff;

	    if ((h | l) < 16) {
		*o++ = (uchar)(h << 4 | l);
		keep = o;
		p += 2;
		continue;
	    }

	    // soft line break after optional whitespace, also at the end
	    const uchar *q = p;

	    while (q < end && (*q == ' ' || *q == '\t'))
		++q;
	    if (q == end || *q == '\n') {
		p = q < end ? q + 1 : q;
	    } else if (*q == '\r' && (q + 1 == end || q[1] == '\n')) {
		p = q + 1 < end ? q + 2 : q + 1;
	    } else {
		*o++ = '=';
		continue;
	    }
	    keep = o;		// whitespace before a soft break is content
	} else if (c == '\n' || (p < end && *p == '\n')) {
	    // hard line break
	    while (o > keep && (o[-1] == ' ' || o[-1] == '\t'))
		--o;
	    if (c == '\r') {
		*o++ = '\r';	// NOLINT
		++p;
	    }
	    *o++ = '\n';	// NOLINT
	} else {
	    // lone CR
	    *o++ = c;
	}
    }
    outsz = (size_t)(o - start);
    *o = '\0';
    return true;
}

// quoted-printable characters that need no encoding: tab, space and printable
// ASCII except '='
static constexpr array<bool, 256> qpplain = [] {
    array<bool, 256> t {};

    for (uint i = 0; i < 256; ++i)
	t[i] = i == '\t' || (i >= ' ' && i < 127 && i != '=');
    return t;
}();

// RFC 2045 quoted-printable: CRLF or LF breaks, lines of at most 76 chars;
// a bare CR and whitespace that would end a line are encoded
void qpencode(const void *in, size_t len, char *&out, size_t &outsz) {
    static constexpr auto hex = [] {
	constexpr char digit[] = "0123456789ABCDEF";
	array<array<char, 2>, 256> t {};

	for (uint i = 0; i < 256; ++i)
	    t[i] = { digit[i >> 4], digit[i & 15] };
	return t;
    }();
    const uchar *p = (const uchar *)in;
    const uchar *end = p + len;
    char *o = out = new char[len * 3 + len / 8 + 8];
    size_t col = 0;

    while (p < end) {
	const uchar c = *p;

	if (c == '\n' || (c == '\r' && end - p > 1 && p[1] == '\n')) {
	    p += c == '\r' ? 2 : 1;
	    o[0] = '\r';
	    o[1] = '\n';
	    o += 2;
	    col = 0;
	    continue;
	}
	if (col == 75) {
	    o[0] = '=';		// fortified memcpy is a libc call
	    o[1] = '\r';
	    o[2] = '\n';
	    o += 3;
	    col = 0;
	}

	// run of characters that need no encoding and fit on the line
	const size_t avail = min((size_t)(end - p), 75 - col);
	size_t n = 0;

#if defined(__AVX2__) || defined(__aarch64__)
	// whole blocks, clamped to the line, so the scalar loop only sees the
	// end of the input. A constant advance doesn't wait for the mask
	while (end - p - (ptrdiff_t)n >= 32) {
	    const vec32 v = load32(p + n);
	    const uint m = qpplain32(v);

	    store32(o + n, v);
	    if (m == ~0U) {
		if ((n += 32) < avail)
		    continue;
	    } else {
		n += (size_t)countr_one(m);
	    }
	    n = min(n, avail);
	    break;
	}
#endif
	WARN_PUSH_DISABLE(6386)
	for (; n < avail && qpplain[p[n]]; ++n)
	    o[n] = (char)p[n];
	WARN_POP()
	// trailing whitespace would be lost
	if (n && (p[n - 1] == ' ' || p[n - 1] == '\t') && (p + n == end ||
	    p[n] == '\r' || p[n] == '\n'))
	    --n;
	if (n) {
	    p += n;
	    o += n;
	    col += n;
	    continue;
	}
	// a whitespace before a break, then any run needing no other handling
	do {
	    const auto &e = hex[*p++];

	    if (col > 72) {
		o[0] = '=';
		o[1] = '\r';
		o[2] = '\n';
		o += 3;
		col = 0;
	    }
	    o[0] = '=';
	    o[1] = e[0];
	    o[2] = e[1];
	    o += 3;
	    col += 3;
	} while (p < end && !qpplain[*p] && *p != '\r' && *p != '\n');
    }
    outsz = (size_t)(o - out);
    *o = '\0';
}


#ifdef __AVX2__
template<Codec C> static inline __m256i sixbits(__m256i v) {
    if (C == UU) {
	v = _mm256_sub_epi8(v, _mm256_set1_epi8(' '));
    } else {
	// offsets by high nibble; '-' is 1 not 2
	const __m256i off = _mm256_setr_epi8(0, 0, -43, -46, -53, -53, -59, -59,
	    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -43, -46, -53, -53, -59, -59, 0, 0, 0,
	    0, 0, 0, 0, 0);
	__m256i hi = _mm256_and_si256(_mm256_srli_epi32(v, 4),
	    _mm256_set1_epi8(15));

	v = _mm256_add_epi8(_mm256_add_epi8(v, _mm256_shuffle_epi8(off, hi)),
	    _mm256_cmpeq_epi8(v, _mm256_set1_epi8('-')));
    }
    return _mm256_and_si256(v, _mm256_set1_epi8(63));
}
#elif defined(__aarch64__)
template<Codec C> static inline uint8x16_t sixbits(uint8x16_t v) {
    if (C == UU) {
	v = vsubq_u8(v, vdupq_n_u8(' '));
    } else {
	// offsets by high nibble; '-' is 1 not 2
	static constexpr uchar off[16] = { 0, 0, (uchar)-43, (uchar)-46,
	    (uchar)-53, (uchar)-53, (uchar)-59, (uchar)-59 };

	v = vaddq_u8(vaddq_u8(v, vqtbl1q_u8(vld1q_u8(off), vshrq_n_u8(v, 4))),
	    vceqq_u8(v, vdupq_n_u8('-')));
    }
    return vandq_u8(v, vdupq_n_u8(63));
}
#endif

template<Codec C> static bool filedecode(const char *in, size_t sz,
    uint &perm, tstring &file, void *&out, size_t &outsz) {
    const uchar *p = (const uchar *)in;
    const uchar *end = p + sz;
    const uchar *name;
    uchar *o;
    auto skipspace = [&] {
	while (p < end && isspace(*p))
	    ++p;
    };
    auto dec = [](uchar c) {
	return C == UU ? (uint)((c - ' ') & 077) : xxvalues[c] & 077U;
    };

    outsz = 0;
    skipspace();
    // cppcheck-suppress knownConditionTrueFalse
    if (end - p < 6 || strnicmp((const char *)p, "begin ", 6) != 0)
	return false;
    p += 5;
    skipspace();
    name = p;
    perm = 0;
    while (p < end && *p >= '0' && *p <= '7')
	perm = perm * 8 + (uint)(*p++ - '0');
    if (p == name || p >= end || !isspace(*p))
	return false;
    skipspace();
    name = p;
    while (p < end && *p && !isspace(*p))
	++p;
    file.assign(name, p);
    if (p >= end)
	return false;
    o = new uchar[(size_t)(end - p) * 3 / 4 + 8];
    out = o;
    for (;;) {
	// skip to the next nonempty line; a line of spaces is data
	const auto *nl = (const uchar *)memchr(p, '\n', (size_t)(end - p));
	uint n;

	p = nl ? nl + 1 : end;
	while (p < end && (*p == '\r' || *p == '\n'))
	    ++p;
	if (p == end)
	    break;

	n = dec(*p++);

	if (!n)
	    break;
#ifdef __AVX2__
	if (n == 45 && end - p >= 60) {
	    // 60 characters to 45 bytes in two 32 character blocks that overlap
	    for (size_t i = 0; i < 2; ++i) {
		__m256i v = sixbits<C>(_mm256_loadu_si256((const __m256i *)(p +
		    i * 28)));

		v = _mm256_maddubs_epi16(v, _mm256_set1_epi32(0x01400140));
		v = _mm256_madd_epi16(v, _mm256_set1_epi32(0x00011000));
		v = _mm256_shuffle_epi8(v, _mm256_setr_epi8(2, 1, 0, 6, 5, 4,
		    10, 9, 8, 14, 13, 12, -1, -1, -1, -1, 2, 1, 0, 6, 5, 4, 10,
		    9, 8, 14, 13, 12, -1, -1, -1, -1));
		v = _mm256_permutevar8x32_epi32(v, _mm256_setr_epi32(0, 1, 2,
		    4, 5, 6, -1, -1));
		_mm_storeu_si128((__m128i *)(o + i * 21),
		    _mm256_castsi256_si128(v));
		_mm_storel_epi64((__m128i *)(o + i * 21 + 16),
		    _mm256_extracti128_si256(v, 1));
	    }
	    p += 60;
	    o += 45;
	    continue;
	}
#elif defined(__aarch64__)
	if (n == 45 && end - p >= 60) {
	    // 60 characters to 45 bytes in four 16 character blocks, the last
	    // of which overlaps the previous one
	    static constexpr uchar order[16] = { 2, 1, 0, 6, 5, 4, 10, 9, 8, 14,
		13, 12, 255, 255, 255, 255 };
	    const uint8x16_t tbl = vld1q_u8(order);

	    for (size_t i = 0; i < 4; ++i) {
		size_t c = i < 3 ? i * 16 : 44, b = i < 3 ? i * 12 : 33;
		uint16x8_t h = vreinterpretq_u16_u8(sixbits<C>(load16(p + c)));

		// 6 bit pairs to 12 bits, then 12 bit pairs to 24
		h = vsraq_n_u16(vshlq_n_u16(vandq_u16(h, vdupq_n_u16(0xff)), 6),
		    h, 8);

		uint32x4_t q = vreinterpretq_u32_u16(h);

		q = vsraq_n_u32(vshlq_n_u32(vandq_u32(q, vdupq_n_u32(0xffff)),
		    12), q, 16);

		uint8x16_t r = vqtbl1q_u8(vreinterpretq_u8_u32(q), tbl);

		vst1_u8(o + b, vget_low_u8(r));
		vst1_u8(o + b + 4, vget_low_u8(vextq_u8(r, r, 4)));
	    }
	    p += 60;
	    o += 45;
	    continue;
	}
#endif
	// full groups of 4 characters
	for (; n >= 3 && end - p >= 4; n -= 3, p += 4, o += 3) {
	    uint v = dec(p[0]) << 18 | dec(p[1]) << 12 | dec(p[2]) << 6 |
		dec(p[3]);

	    o[0] = (uchar)(v >> 16);
	    o[1] = (uchar)(v >> 8);
	    o[2] = (uchar)v;
	}
	if (n) {
	    // final partial group of 1 or 2 bytes needs n + 1 characters
	    if (n >= 3 || end - p < (ptrdiff_t)n + 1) {
		delete [] (uchar *)out;
		out = nullptr;
		return false;
	    }

	    uint v = dec(p[0]) << 18 | dec(p[1]) << 12 | (n > 1 ?
		dec(p[2]) << 6 : 0);

	    *o++ = (uchar)(v >> 16);
	    if (n > 1)
		*o++ = (uchar)(v >> 8);
	    // the encoder pads the group to 4 characters
	    p += min((ptrdiff_t)4, end - p);
	}
    }
    outsz = (size_t)(o - (uchar *)out);
    *o = '\0';
    skipspace();
    // cppcheck-suppress knownConditionTrueFalse
    if (end - p < 3 || memcmp(p, "end", 3) != 0) {
	delete [] (uchar *)out;
	out = nullptr;
	return false;
    }
    return true;
}

template<Codec C> static void fileencode(const tchar *file, const void *in,
    size_t len, char *&out, size_t &outsz) {
    static constexpr char begin[] = "begin 644 ";
    static constexpr char end[] = "\r\nend\r\n";
    string filestr = tchartoachar(file);

    out = new char[sizeof (begin) + filestr.size() + 2 + (len + 2) / 3 * 4 +
	(len + 44) / 45 * 3 + 1 + sizeof (end) + 32];
    // copy_n inlines constant sizes that a fortified memcpy would call
    copy_n(begin, sizeof (begin) - 1, out);
    outsz = sizeof (begin) - 1;
    memcpy(out + outsz, filestr.data(), filestr.size());
    outsz += filestr.size();
    out[outsz++] = '\r';
    out[outsz++] = '\n';
    outsz += encode<C>((const uchar *)in, len, out + outsz, true);
    out[outsz++] = codecchar<C>(0);
    copy_n(end, sizeof (end), out + outsz);
    outsz += sizeof (end) - 1;
}

bool uudecode(const char *in, size_t sz, uint &perm, tstring &file, void *&out,
    size_t &outsz) {
    return filedecode<UU>(in, sz, perm, file, out, outsz);
}

bool xxdecode(const char *in, size_t sz, uint &perm, tstring &file, void *&out,
    size_t &outsz) {
    return filedecode<XX>(in, sz, perm, file, out, outsz);
}

void uuencode(const tchar *file, const void *in, size_t len, char *&out,
    size_t &outsz) {
    fileencode<UU>(file, in, len, out, outsz);
}

void xxencode(const tchar *file, const void *in, size_t len, char *&out,
    size_t &outsz) {
    fileencode<XX>(file, in, len, out, outsz);
}

// the number of bare LFs that stuff() changes to CRLF
size_t SMTPClient::barelfs(const char *p, const char *end) {
    size_t n = 0;

    if (p < end)
	n = *p++ == '\n';
#ifdef __AVX2__
    for (; end - p >= 32; p += 32)
	n += (size_t)popcount((uint)_mm256_movemask_epi8(stuffhits<false>(p)));
#elif defined(__aarch64__)
    for (; end - p >= 16; p += 16)
	n += (size_t)popcount(nibmask(stuffhits<false>(p))) / 4;
#endif
    for (; p < end; ++p)
	if (*p == '\n' && p[-1] != '\r')
	    ++n;
    return n;
}

// base64 without line breaks
string SMTPClient::base64line(string_view in) {
    string s((in.size() + 2) / 3 * 4, '\0');

    encode<B64>((const uchar *)in.data(), in.size(), s.data(), false);
    return s;
}

// RFC 2047 encoded-words for UTF-8 text, folded and split on character
// boundaries so that no encoded-word exceeds 75 characters
void SMTPClient::encodedwords(string &out, string_view text) {
    static constexpr size_t maxbytes = 45;	// 60 base64 characters

    for (size_t pos = 0; pos < text.size();) {
	size_t end = min(pos + maxbytes, text.size());

	while (end < text.size() && end > pos + 1 &&
	    ((uchar)text[end] & 0xc0) == 0x80)
	    --end;
	if (pos)
	    out += "\r\n ";
	out += "=?UTF-8?B?";
	out += base64line(text.substr(pos, end - pos));
	out += "?=";
	pos = end;
    }
}

// RFC 2047 encode UTF-8 words of unstructured header text, merging adjacent
// ones because a decoder drops the whitespace between them
string SMTPClient::encodewords(string_view text) {
    static constexpr const char *ws = " \t";	// hdrtext() dropped CR/LF
    string out;
    auto wordend = [&](size_t p) {
	size_t e = text.find_first_of(ws, p);

	return e == text.npos ? text.size() : e;
    };

    out.reserve(text.size() * 2);
    for (size_t pos = 0; pos < text.size();) {
	size_t start = text.find_first_not_of(ws, pos);

	if (start == text.npos)
	    start = text.size();
	out.append(text, pos, start - pos);
	if (start == text.size())
	    break;

	size_t end = wordend(start);

	if (!highbit8(text.substr(start, end - start))) {
	    out.append(text, start, end - start);
	    pos = end;
	    continue;
	}
	for (;;) {
	    size_t next = text.find_first_not_of(ws, end);

	    if (next == text.npos)
		break;

	    size_t nend = wordend(next);

	    if (!highbit8(text.substr(next, nend - next)))
		break;
	    end = nend;
	}
	encodedwords(out, text.substr(start, end - start));
	pos = end;
    }
    return out;
}

// IDNA encode a UTF-8 domain label by label, lower casing ASCII. There is no
// Unicode normalization or mapping (IDNA2008) - the name must be normalized
bool SMTPClient::idna(string_view domain, string &out) {
    for (size_t pos = 0; pos <= domain.size();) {
	size_t end = min(domain.find('.', pos), domain.size());
	string_view label = domain.substr(pos, end - pos);
	vector<char32_t> cp;

	if (!utf8decode(label, cp))
	    return false;
	if (ranges::all_of(cp, [](char32_t c) { return c < 0x80; })) {
	    out += label;
	} else {
	    size_t start = out.size();

	    for (char32_t &c : cp) {
		if (c >= 'A' && c <= 'Z')
		    c += 'a' - 'A';
	    }
	    out += "xn--";
	    if (!punycode(cp, out) || out.size() - start > 63)
		return false;
	}
	if (end < domain.size())
	    out += '.';
	pos = end + 1;
    }
    return true;
}

// case-insensitive search: ESMTP keywords and parameters ignore case
size_t SMTPClient::ifind(tstring_view s, tstring_view needle) {
    const auto r = ranges::search(s, needle, [](tchar a, tchar b) {
	return totupper(a) == totupper(b);
    });

    return r.empty() ? tstring_view::npos : (size_t)(r.begin() - s.begin());
}

// parameter names match exactly, ignoring case and any =value
bool SMTPClient::hasparm(tstring_view parms, tstring_view name) {
    return ranges::any_of(views::split(parms, T(' ')), [name](const auto &part) {
	const tstring_view p(part);
	const tstring_view n = p.substr(0, p.find('='));

	return n.size() == name.size() && ifind(n, name) == 0;
    });
}

// RFC 3492 punycode encoder
bool SMTPClient::punycode(const vector<char32_t> &in, string &out) {
    static constexpr uint32_t base = 36, tmin = 1, tmax = 26, skew = 38;
    static constexpr uint32_t damp = 700, initial_bias = 72, initial_n = 128;
    auto digit = [](uint32_t d) {
	return (char)(d < 26 ? 'a' + d : '0' + d - 26);
    };
    auto adapt = [](uint32_t delta, uint32_t points, bool first) {
	uint32_t k = 0;

	delta = first ? delta / damp : delta / 2;
	delta += delta / points;
	for (; delta > ((base - tmin) * tmax) / 2; k += base)
	    delta /= base - tmin;
	return k + (base - tmin + 1) * delta / (delta + skew);
    };
    uint32_t n = initial_n, delta = 0, bias = initial_bias;
    size_t h = (size_t)ranges::count_if(in, [](char32_t c) {
	return c < 0x80;
    });
    const size_t b = h;

    for (char32_t c : in) {
	if (c < 0x80)
	    out += (char)c;
    }
    if (b)
	out += '-';
    while (h < in.size()) {
	uint32_t m = UINT32_MAX;

	for (char32_t c : in) {
	    if (c >= n && c < m)
		m = c;
	}
	if (m - n > (UINT32_MAX - delta) / (uint32_t)(h + 1))
	    return false;
	delta += (m - n) * (uint32_t)(h + 1);
	n = m;
	for (char32_t c : in) {
	    // cppcheck-suppress knownConditionTrueFalse
	    if (c < n && ++delta == 0)
		return false;
	    if (c != n)
		continue;
	    uint32_t q = delta;

	    for (uint32_t k = base;; k += base) {
		uint32_t t = k <= bias ? tmin : k >= bias + tmax ? tmax :
		    k - bias;

		if (q < t)
		    break;
		out += digit(t + (q - t) % (base - t));
		q = (q - t) / (base - t);
	    }
	    out += digit(q);
	    bias = adapt(delta, (uint32_t)(h + 1), h == b);
	    delta = 0;
	    ++h;
	}
	++delta;
	++n;
    }
    return true;
}

tstring SMTPClient::sasl64(const string &in) {
    return astringtotstring(base64line(in));
}

#ifdef __AVX2__
// bare LFs and, with dots, leading dots in the 32 bytes at p, p[-1] must be
// readable
template<bool dots> inline __m256i SMTPClient::stuffhits(const char *p) {
    __m256i v = _mm256_loadu_si256((const __m256i *)p);
    __m256i prev = _mm256_loadu_si256((const __m256i *)(p - 1));
    __m256i h = _mm256_andnot_si256(_mm256_cmpeq_epi8(prev,
	_mm256_set1_epi8('\r')), _mm256_cmpeq_epi8(v, _mm256_set1_epi8('\n')));

    if constexpr (dots) {
	h = _mm256_or_si256(h, _mm256_and_si256(_mm256_cmpeq_epi8(prev,
	    _mm256_set1_epi8('\n')), _mm256_cmpeq_epi8(v,
	    _mm256_set1_epi8('.'))));
    }
    return h;
}
#elif defined(__aarch64__)
// bare LFs and, with dots, leading dots in the 16 bytes at p, p[-1] must be
// readable
template<bool dots> inline uint8x16_t SMTPClient::stuffhits(const char *p) {
    uint8x16_t v = load16(p);
    uint8x16_t prev = load16(p - 1);
    const uint8x16_t lf = vdupq_n_u8('\n');
    uint8x16_t h = vbicq_u8(vceqq_u8(v, lf), vceqq_u8(prev,
	vdupq_n_u8('\r')));

    if constexpr (dots)
	h = vorrq_u8(h, vandq_u8(vceqq_u8(prev, lf), vceqq_u8(v,
	    vdupq_n_u8('.'))));
    return h;
}
#endif

// next position at or after p to fix: an LF not after a CR or, with dots, a
// '.' starting a line. start is the start of a line
template<bool dots> const char *SMTPClient::stuffscan(const char *p,
    const char *end, const char *start) {
#if defined(__AVX2__) || defined(__aarch64__)
    if (p == start && p < end) {
	if ((dots && *p == '.') || *p == '\n')
	    return p;
	++p;
    }
#endif
#ifdef __AVX2__
    // mail is mostly clean, test 4 blocks at a time and find the hit below
    for (; end - p >= 128; p += 128) {
	__m256i h = _mm256_or_si256(_mm256_or_si256(stuffhits<dots>(p),
	    stuffhits<dots>(p + 32)), _mm256_or_si256(stuffhits<dots>(p + 64),
	    stuffhits<dots>(p + 96)));

	if (!_mm256_testz_si256(h, h))
	    break;
    }
    for (; end - p >= 32; p += 32) {
	uint m = (uint)_mm256_movemask_epi8(stuffhits<dots>(p));

	if (m)
	    return p + std::countr_zero(m);
    }
#elif defined(__aarch64__)
    // mail is mostly clean, test 4 blocks at a time and find the hit below
    for (; end - p >= 64; p += 64) {
	uint8x16_t h = vorrq_u8(vorrq_u8(stuffhits<dots>(p),
	    stuffhits<dots>(p + 16)), vorrq_u8(stuffhits<dots>(p + 32),
	    stuffhits<dots>(p + 48)));

	if (vmaxvq_u8(h))
	    break;
    }
    for (; end - p >= 16; p += 16) {
	uint64_t m = nibmask(stuffhits<dots>(p));

	if (m)
	    return p + std::countr_zero(m) / 4;
    }
#endif
    while (p < end) {
	if (dots && *p == '.' && (p == start || p[-1] == '\n'))
	    return p;

	const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));

	if (!nl)
	    break;
	if (nl == start || nl[-1] != '\r')
	    return nl;
	p = nl + 1;
    }
    return end;
}

// strictly decode UTF-8 into code points
bool SMTPClient::utf8decode(string_view s, vector<char32_t> &cp) {
    for (size_t i = 0; i < s.size();) {
	uchar c = (uchar)s[i];
	char32_t v;
	size_t n;

	if (c < 0x80) {
	    v = c;
	    n = 0;
	} else if ((c & 0xe0) == 0xc0) {
	    v = c & 0x1f;
	    n = 1;
	} else if ((c & 0xf0) == 0xe0) {
	    v = c & 0x0f;
	    n = 2;
	} else if ((c & 0xf8) == 0xf0) {
	    v = c & 0x07;
	    n = 3;
	} else {
	    return false;
	}
	if (i + n >= s.size())
	    return false;
	for (size_t k = 1; k <= n; ++k) {
	    uchar b = (uchar)s[i + k];

	    if ((b & 0xc0) != 0x80)
		return false;
	    v = (v << 6) | (b & 0x3f);
	}
	// reject overlong encodings, surrogates and out of range values
	if ((n == 1 && v < 0x80) || (n == 2 && v < 0x800) ||
	    (n == 3 && v < 0x10000) || v > 0x10ffff ||
	    (v >= 0xd800 && v <= 0xdfff))
	    return false;
	cp.push_back(v);
	i += n + 1;
    }
    return true;
}

bool SMTPClient::add(vector<tstring> *v, const RFC821Addr &addr,
    const tchar *parms) {
    tstring sent = addr.address();
    bool ret;

    if (!addr.error().empty() || sent.empty()) {
	sts = T("501 5.1.3 Invalid address");
	rejectedv.emplace_back(sent, sts);
	return false;
    }
    ret = rcptcmd(sent, parms);
    if (v)
	v->push_back(std::move(sent));
    return ret;
}

bool SMTPClient::add(vector<tstring> *v, const RFC822Addr &addrs,
    const tchar *parms) {
    bool ret = true;

    if (!addrs.size() || masked(addrs))
	return false;
    for (uint u = 0; u < addrs.size(); u++) {
	tstring orig = addrs.address(u), sent = orig;

	ret = rcptcmd(sent, parms) && ret;
	if (v)
	    v->push_back(hdraddr(addrs, u, orig, sent));
    }
    return ret;
}

void SMTPClient::attribute(const tchar *attr, const tchar *val) {
    tstring s(attr);

    s += T(": ");
    s += val;
    hdrv.emplace_back(std::move(s));
}

bool SMTPClient::auth(const tchar *id, const tchar *pass) {
    string aid(tchartoachar(id)), apass(tchartoachar(pass));

    if (!exts_find(T("AUTH "))) {
	// return "success" if server is open and does not allow auth
	return true;
    } else if (exts_find(T(" PLAIN"))) {
	// RFC 4616: [authzid] NUL authcid NUL passwd
	return cmd(T("AUTH PLAIN"), sasl64('\0' + aid + '\0' + apass).c_str(),
	    235);
    } else if (exts_find(T(" LOGIN"))) {
	return cmd(T("AUTH LOGIN"), sasl64(aid).c_str(), 334) &&
	    sendcmd(sasl64(apass), nullptr, 235, false);
    }
    return false;
}

bool SMTPClient::sendcmd(tstring_view s1, const tchar *s2, int retcode, bool
    check) {
    multi.erase();
    if (fstrm) {
	multi = sts = format(T("{}"), retcode);
	return true;
    }
    if (chunked) {
	// a command abandons a message buffered for BDAT
	buffer(false);
	bstrm.str({});
    } else if (strm == &bstrm && (datasent || !pipelined)) {
	// unsent held commands drop; the server waits for a message after DATA
	const bool drop = serial && !datasent && (expectv.empty() || !released);

	unhold();
	if (!drop)
	    return disconnect();
	dropexpect();
    }
    if (s1.data()) {
#ifdef UNICODE
	const string as1(tstringtoastring(tstring(s1)));
	const string as2(s2 ? tchartoachar(s2) : "");
#else
	const string_view as1(s1), as2(s2 ? s2 : "");
#endif

	// prevent SMTP command injection via CR/LF in caller data
	if ((check && as1.find_first_of("\r\n") != as1.npos) ||
	    as2.find_first_of("\r\n") != as2.npos) {
	    sts = T("501 5.5.2 Invalid character in command");
	    return false;
	}
	strm->write(as1.data(), (streamsize)as1.size());
	if (s2) {
	    bool colon = as1.ends_with(':');
	    bool addbracket = colon && !as2.starts_with('<');

	    if (addbracket)
		strm->put('<');
	    else if (!colon)
		strm->put(' ');
	    strm->write(as2.data(), (streamsize)as2.size());
	    if (addbracket)
		strm->put('>');
	}
	strm->write(crlf, 2);
    }
    if (pipelined || retcode == CMD_NOREPLY) {
	// do not wait for a reply - PIPELINING, BDAT
	if (!strm->good())
	    return disconnect();
	if (pipelined && retcode != CMD_NOREPLY)
	    expectv.push_back({ {}, retcode, false, strm == &bstrm ?
		bstrm.view().size() : 0 });
	return true;
    }
    // replies to earlier pipelined commands arrive first
    if (!expectv.empty())
	replies();
    return reply() && code() == retcode;
}

// read a line, a line that does not fit sets failbit and one cut off by EOF
// is incomplete
static bool readline(istream &is, tstring &s) {
#ifdef UNICODE
    char line[MAX_REPLY_LINE];

    is.getline(line, sizeof (line));
    if (is.good())
	s = astringtotstring(string(line));
#else
    s.resize_and_overwrite(MAX_REPLY_LINE, [&is](char *p, size_t n) {
	is.getline(p, (streamsize)n);
	return is.good() ? (size_t)is.gcount() - 1 : 0;
    });
#endif
    return is.good();
}

bool SMTPClient::disconnect(void) {
    sock.close();
    multi.erase();
    rlines = 0;
    sts = T("000 socket disconnect");
    dlogd(Log::mod(T("smtp")), Log::kv(T("action"), T("disconnect")));
    return false;
}

int SMTPClient::replyline(void) {
    sts.erase(sts.find_last_not_of(T(" \t\r\n")) + 1);
    // the text is optional: "250" is a complete reply
    if (sts.length() < 3 || !istdigit(sts[0]) || !istdigit(sts[1]) ||
	!istdigit(sts[2]) || (sts.length() > 3 && sts[3] != '-' &&
	sts[3] != ' ') || rlines >= MAX_REPLY_LINES) {
	dlogd(Log::mod(T("smtp")), Log::kv(T("data"), T("invalid")),
	    Log::kv(T("reply"), sts.c_str()));
	// the position in the reply stream is unknown
	sock.close();
	rlines = 0;
	return -1;
    }
    if (rlines++)		// even after an empty first line
	multi += '\n';
    else
	multi.erase();
    if (sts.length() > 4)
	multi += tstring_view(sts).substr(4);
    dlogt(Log::mod(T("smtp")), Log::kv(T("reply"), sts.c_str()));
    if (sts[3] == '-')
	return 0;
    rlines = 0;
    return 1;
}

bool SMTPClient::reply() {
    int r = 0;

    while (!r) {
	if (!readline(sstrm, sts))
	    return disconnect();
	r = replyline();
    }
    return r > 0;
}

int SMTPClient::bufreplies(void) {
    auto &sb = *sstrm.rdbuf();

    while (gotn < max<size_t>(expectv.size(), 1)) {
	const string_view in = sb.avail();
	const size_t nl = in.substr(0, MAX_REPLY_LINE).find('\n');
	int r;

	if (held())
	    return 1;			// release() sends the next held bytes
	if (nl == in.npos) {
	    if (in.size() < MAX_REPLY_LINE)
		return 0;
	    disconnect();		// no room for a line this long
	    return -1;
	}
#ifdef UNICODE
	sts = astringtotstring(string(in.substr(0, nl)));
#else
	sts = in.substr(0, nl);
#endif
	sb.consume(nl + 1);
	if ((r = replyline()) < 0)
	    return r;
	if (!r)
	    continue;
	if (expectv.empty())
	    return 1;
	tally();
    }
    return 1;
}

// match the reply in sts to the next expected one
void SMTPClient::tally(void) {
    Expect *e = &expectv[gotn];
    bool rcpt;

    // LMTP: the end of a message has a reply per recipient accepted by now
    if (e->delivery && e->rcpt.empty()) {
	refused = rejectedv.size();
	if (!acceptedv.empty()) {
	    expectv.pop_back();
	    for (const auto &r : acceptedv)
		expectv.emplace_back(r, 250, true, 0);
	    e = &expectv[gotn];
	}
    }
    ++gotn;
    rcpt = !e->rcpt.empty() && !e->delivery;
    resultsv.push_back(sts);
    // RCPT 251: not local, will forward; VRFY (252) takes any 2yz
    if (code() == e->code || (rcpt && code() == 251) || (e->code == 252 &&
	code() / 100 == 2)) {
	if (rcpt)
	    acceptedv.push_back(std::move(e->rcpt));
	return;
    }
    dlogd(Log::mod(T("smtp")), Log::kv(T("expected"), e->code),
	Log::kv(T("rcpt"), e->rcpt), Log::kv(T("reply"), sts));
    if (!e->rcpt.empty())
	rejectedv.emplace_back(std::move(e->rcpt), sts);
    else if (badsts.empty())
	badsts = sts;
}

// every expected reply is in: fail if one was refused other than for a RCPT
bool SMTPClient::settled(void) {
    const bool ok = badsts.empty();

    if (!ok)
	sts = std::move(badsts);
    dropexpect();
    return ok;
}

bool SMTPClient::replies() {
    while (gotn < expectv.size()) {
	int r;

	if (held() && (r = release()) <= 0) {
	    if (r < 0)
		sock.close();
	    return false;
	}
	if (!reply()) {
	    dropexpect();
	    return false;
	}
	tally();
    }
    return settled();
}

int SMTPClient::release(void) {
    const bool data = gotn && expectv[gotn - 1].code == 354;
    const bool go = code() == 354;

    if (!data || (go && badsts.empty() && !acceptedv.empty())) {
	const size_t end = expectv[gotn].end;
	const char *base = bstrm.view().data();

	for (; heldn < heldv.size() && heldv[heldn].pos < end; heldn++) {
	    const Held &h = heldv[heldn];

	    sstrm.write(base + released, (streamsize)(h.pos - released));
	    released = h.pos;
	    stuffout(sstrm, h.p, h.sz, h.dots);
	}
	sstrm.write(base + released, (streamsize)(end - released));
	released = end;
	if (sstrm.flush())
	    return 1;
	sts = T("000 socket disconnect");
	dropexpect();
	return -1;
    }
    unhold();
    if (!badsts.empty())
	sts = std::move(badsts);
    else
	sts = rejectedv.empty() ? T("554 5.5.1 No valid recipients") :
	    rejectedv.front().second;
    dropexpect();
    if (!go)
	return 0;
    // only a disconnect aborts a DATA accepted for a failed transaction
    dlogd(Log::mod(T("smtp")), Log::kv(T("action"), T("abort")),
	Log::status(sts));
    return -1;
}

bool SMTPClient::connect(const Sockaddr &addr, uint to) {
    bool ret;

    if (fstrm)
	return true;
    peer = addr;
    sock.close();
    if (!addr.port()) {
	Sockaddr tmp(addr);

	tmp.port(25);
	ret = sock.connect(tmp, to);
    } else {
	ret = sock.connect(addr, to);
    }
    if (!ret) {
	sts = T("000 socket connect failed: ") + sock.errstr();
	sock.close();
	return false;
    }
    reset();
    if (!onconnect() || (sock.layer() && sock.handshake() <= 0)) {
	sts = T("000 socket handshake failed: ") + sock.errstr();
	sock.close();
	return false;
    }
    return sendcmd({}, nullptr, 220, false);
}

void SMTPClient::unhold(void) {
    bstrm.str({});
    heldn = 0;
    heldv.clear();
    released = 0;
    if (exchange(serial, false))
	pipelined = false;
    if (strm == &bstrm && !chunked)
	strm = &sstrm;
}

void SMTPClient::reset(void) {
    sock.nodelay(true);
    exts.erase();
    ext_8bitmime = ext_chunking = ext_smtputf8 = lmtp = pipelined = false;
    maxsz = 0;
    dropexpect();
    rlines = 0;
    resultsv.clear();
    timeout(rtmo, wtmo);
    dropinput();
}

// RFC 5321 3.2: fall back to HELO for a server without ESMTP
bool SMTPClient::ehlo(const tchar *domain) {
    return hello(T("EHLO"), domain) || (code() / 100 == 5 && helo(domain));
}

bool SMTPClient::hello(tstring_view c, const tchar *domain) {
    if (!sendcmd(c, domain ? domain : Sockaddr::hostname().c_str(), 250,
	false))
	return false;
    greeted(c);
    return true;
}

void SMTPClient::greeted(tstring_view c) {
    // the greeting line is followed by one extension per line
    size_t nl = multi.find('\n');

    exts = nl == tstring::npos ? tstring() : multi.substr(nl + 1);
    ext_8bitmime = exts_find(T("8BITMIME"));
    ext_chunking = exts_find(T("CHUNKING"));
    ext_smtputf8 = exts_find(T("SMTPUTF8"));
    if (size_t pos = ifind(exts, T("SIZE ")); pos != tstring_view::npos)
	maxsz = (size_t)tstrtoul(exts.c_str() + pos + 5, nullptr, 10);
    else
	maxsz = 0;
    lmtp = c[0] == 'L';
    dlogd(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("exts"), exts),
	Log::kv(T("chunking"), ext_chunking), Log::kv(T("smtputf8"),
	ext_smtputf8));
}

bool SMTPClient::from(const tchar *id, const tchar *parms) {
    tstring sent(id), s;

    // replies left from an abandoned pipelined transaction; async rset() reads
    // them without blocking
    if (asyncdata && !expectv.empty()) {
	sts = T("000 replies pending");
	return false;
    }
    replies();
    if (strm == &bstrm && datasent && !chunked) {
	unhold();			// the server waits for the message
	return disconnect();
    }
    unhold();
    tov.clear();
    ccv.clear();
    bccv.clear();
    hdrv.clear();
    resultsv.clear();
    acceptedv.clear();
    rejectedv.clear();
    sub.erase();
    frm.erase();
    strm->flush();
    strm->clear();
    datasent = false;
    mime = false;
    utf8decl = false;
    bdatsz = 0;
    if (!envarg(T("from"), sent, parms, true, true, s, &utf8decl))
	return false;
    frm = sent.empty() ? T("<>") : std::move(sent);
    if (asyncdata && !pipelined && !fstrm)
	hold();
    return cmd(T("MAIL FROM:"), s.c_str());
}

bool SMTPClient::xclient(const tchar *xclient_cmd) {
    // a server that resets the session after XCLIENT replies with a 220
    return cmd(T("XCLIENT"), xclient_cmd) || code() == 220;
}

bool SMTPClient::from(const RFC821Addr &addr, const tchar *parms) {
    if (!addr.error().empty()) {
	sts = T("501 5.1.7 Invalid sender address");
	return false;
    }
    return from(addr.address().c_str(), parms);
}

bool SMTPClient::from(const RFC822Addr &addr, const tchar *parms) {
    if (!addr.size() || masked(addr))
	return false;
    if (addr.size() > 1) {
	sts = T("553 5.1.7 Multiple sender addresses");
	return false;
    }

    tstring orig = addr.address();
    bool ret = from(orig.c_str(), parms);

    frm = hdraddr(addr, 0, orig, frm.empty() ? orig : frm);
    return ret;
}

bool SMTPClient::helo(const tchar *domain) {
    return hello(T("HELO"), domain);
}

bool SMTPClient::lhlo(const tchar *domain) {
    return hello(T("LHLO"), domain);
}

bool SMTPClient::quit() {
    pipelined = false;

    bool ret = cmd(T("QUIT"), nullptr, 221);

    sock.close();
    return ret || code() == 421;
}

bool SMTPClient::rcpt(const tchar *id, const tchar *parms) {
    return rcpt(RFC822Addr(id, true), parms);
}

// id is replaced with the address sent to the server
bool SMTPClient::rcptcmd(tstring &id, const tchar *parms) {
    tstring arg;
    bool ok = downgrade(T("rcpt"), id, canutf8());

    // cmd() adds the brackets only if there are no parameters after them
    if (ok && parms && *parms) {
	if (id[0] == '<') {
	    arg = id;
	} else {
	    arg = T('<');
	    arg += id;
	    arg += T('>');
	}
	arg += T(' ');
	arg += parms;
    }
    // 251 is a forward; a bad reply closes the socket
    if (!ok || !(cmd(T("RCPT TO:"), arg.empty() ? id.c_str() : arg.c_str()) ||
	(code() == 251 && sock.open()))) {
	rejectedv.emplace_back(id, sts);
	return false;
    }
    if (pipelined && !fstrm)
	expectv.back().rcpt = id;
    else
	acceptedv.push_back(id);
    return true;
}

// Without server SMTPUTF8 support an internationalized domain is IDNA encoded.
// A UTF-8 local part cannot be encoded so the address is rejected
bool SMTPClient::downgrade(const tchar *c, tstring &id, bool utf8) {
    if (utf8 || !highbit(id))
	return true;

    RFC821Addr a(id.c_str(), true);
    string puny;

    if (!a.error().empty()) {
	sts = T("501 5.1.3 Invalid address");
    } else if (highbit(a.local())) {
	sts = T("550 5.6.7 SMTPUTF8 required but unavailable");
    } else if (!idna(tstringtoastring(a.domain()), puny)) {
	sts = T("501 5.1.2 Invalid internationalized domain name");
    } else {
	a.setDomain(astringtotstring(puny).c_str());
	id = id[0] == '<' ? T('<') + a.address() + T('>') : a.address();
	dlogt(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("downgrade"), id));
	return true;
    }
    dlogd(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("id"), id),
	Log::kv(T("exts"), exts), Log::status(sts));
    return false;
}

// build a MAIL FROM / VRFY argument [<]id[>] [parms] [SMTPUTF8] and set id
// to the address sent. SMTPUTF8 is declared if the server supports it and
// the address or parms need it. always declares 8BITMIME before the body is
// known
bool SMTPClient::envarg(const tchar *c, tstring &id, const tchar *parms,
    bool brkt, bool always, tstring &arg, bool *declared) {
    const tstring_view p(parms ? parms : T(""));
    const bool given = hasparm(p, T("SMTPUTF8"));
    const bool utf8 = (given || highbit(id)) && (ext_smtputf8 || fstrm);

    if (given && !utf8) {
	sts = T("550 5.6.7 SMTPUTF8 required but unavailable");
	dlogd(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("exts"), exts),
	    Log::status(sts));
	return false;
    }
    if (!downgrade(c, id, utf8))
	return false;
    if (!brkt || (!id.empty() && id[0] == '<')) {
	arg = id;
    } else {
	arg = T('<');
	arg += id;
	arg += T('>');
    }
    if (parms && *parms) {
	arg += T(' ');
	arg += parms;
    }
    if (utf8 && !given)
	arg += T(" SMTPUTF8");
    // declared up front as 8bit MIME parts need it (RFC 6152)
    if (always && ext_8bitmime && !hasparm(p, T("BODY")))
	arg += T(" BODY=8BITMIME");
    if (declared)
	*declared = utf8;
    dlogt(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("arg"), arg));
    return true;
}

// UTF-8 replaced by '=' while parsing would send a different address
bool SMTPClient::masked(const RFC822Addr &addr) {
    if (!addr.masked())
	return false;
    sts = T("501 5.1.3 UTF-8 address parsed without SMTPUTF8");
    return true;
}

// bare CR/LF in caller text would inject headers or end the DATA early
static string noeol(string s) {
    erase_if(s, [](char c) { return c == '\r' || c == '\n'; });
    return s;
}

// header text - without SMTPUTF8 any UTF-8 is RFC 2047 encoded
string SMTPClient::hdrtext(const tchar *s) const {
    string a(noeol(tchartoachar(s)));

    if (canutf8() || !highbit8(a))
	return a;
    return encodewords(a);
}

// header form of an envelope address using the (possibly downgraded) sent
// address; without SMTPUTF8 a UTF-8 display name is RFC 2047 encoded
tstring SMTPClient::hdraddr(const RFC822Addr &addr, uint u, const tstring &orig,
    const tstring &sent) const {
    tstring phrase = addr.phrase(u);

    if (!canutf8() && highbit(phrase)) {
	string enc;

	encodedwords(enc, tstringtoastring(phrase));
	return astringtotstring(enc) + T(' ') + sent;
    }

    tstring hdr = addr.address(u, true);

    if (sent != orig)
	hdr.replace(hdr.size() - orig.size(), orig.size(), sent);
    return hdr;
}

bool SMTPClient::vrfy(const tchar *id, const tchar *parms) {
    return vrfy(RFC822Addr(id, true), parms);
}

bool SMTPClient::vrfy(const RFC822Addr &addr, const tchar *parms) {
    pipelined = false;
    return verify(addr, parms);
}

bool SMTPClient::verify(const RFC822Addr &addr, const tchar *parms) {
    bool ret = true;

    if (!addr.size() || masked(addr))
	return false;
    for (uint u = 0; u < addr.size(); ++u) {
	tstring id = addr.address(u, false, false), arg;

	// 252: cannot verify but will accept
	ret = envarg(T("vrfy"), id, parms, false, false, arg) &&
	    (cmd(T("VRFY"), arg.c_str(), 252) || code() / 100 == 2) && ret;
    }
    return ret;
}

bool SMTPClient::data(const void *start, size_t sz, bool dotstuff) {
    if (!datasent && !startdata())
	return false;
    return !start || stuff(start, sz, dotstuff, true);
}

bool SMTPClient::rawdata(tstring_view msg) {
#ifdef UNICODE
    const string a(tstringtoastring(tstring(msg)));

    // a is temporary so it must be copied
    return (datasent || startdata()) && stuff(a.data(), a.size());
#else
    return data(msg.data(), msg.size());
#endif
}

// 16 base64 characters from the pid and a counter
static void msgid(char *out) {
    static atomic nextmid(((uint64_t)seconds() << 18) ^ uticks());
    uint64_t mid = nextmid++;
    pid_t pid = getpid();
    char buf[12];

    memcpy(buf, &pid, 4);
    memcpy(buf + 4, &mid, 8);
    encode<B64>((const uchar *)buf, 12, out, false);
}

// the boundary must be unpredictable so content cannot contain it
bool SMTPClient::genboundary(void) {
    uint64_t rnd[2];

#ifdef _WIN32
    if (BCryptGenRandom(nullptr, (PUCHAR)rnd, sizeof (rnd),
	BCRYPT_USE_SYSTEM_PREFERRED_RNG)) {
#else
    if (getentropy(rnd, sizeof (rnd))) {
#endif
	sts = T("451 4.3.0 Random source unavailable");
	return false;
    }
    boundary = format("--{:016x}{:016x}", rnd[0], rnd[1]);
    return true;
}

// fill in the Date header template
static bool datehdr(char *date) {
    static constexpr const char days[][4] = { "Sun", "Mon", "Tue", "Wed",
	"Thu", "Fri", "Sat" };
    static constexpr const char months[][4] = { "Jan", "Feb", "Mar", "Apr",
	"May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    time_t now = seconds();
    tm tmbuf{};
    long off;
    const auto two = [](char *p, long v) {
	p[0] = (char)('0' + v / 10);
	p[1] = (char)('0' + v % 10);
    };

    if (localtime_r(&now, &tmbuf) == nullptr)
	return false;
#ifdef _WIN32
    off = -_timezone + (tmbuf.tm_isdst > 0 ? 3600L : 0L);
#else
    off = tmbuf.tm_gmtoff;
#endif
    memcpy(date + 6, days[tmbuf.tm_wday], 3);
    two(date + 11, tmbuf.tm_mday);
    memcpy(date + 14, months[tmbuf.tm_mon], 3);
    two(date + 18, (tmbuf.tm_year + 1900) / 100);
    two(date + 20, tmbuf.tm_year % 100);
    two(date + 23, tmbuf.tm_hour);
    two(date + 26, tmbuf.tm_min);
    two(date + 29, tmbuf.tm_sec);
    date[32] = off < 0 ? '-' : '+';
    off = labs(off) / 60;
    two(date + 33, off / 60);
    two(date + 35, off % 60);
    return true;
}

bool SMTPClient::data(bool m, const tchar *txt) {
    char id[16], date[] = "Date: Ddd, DD Mmm YYYY HH:MM:SS +HHMM\r\n";
    string_view body;
    unique_ptr<char[]> enc;
    const char *cte = nullptr;
#ifdef UNICODE
    string as;
#endif

    mime = m;
    if (!datehdr(date) || (mime && !genboundary()) || !startdata())
	return false;
    msgid(id);
    *strm << "Message-ID: <" << string_view(id, 16) << '@' <<
	tstringtoastring(Sockaddr::hostname()) << '>' << crlf;
    strm->write(date, sizeof (date) - 1);
    *strm << "From: " << noeol(tstringtoastring(frm)) << crlf;
    recip(T("To: "), tov);
    recip(T("Cc: "), ccv);
    *strm << "Subject: " << hdrtext(sub.c_str()) << crlf;
    for (const auto &h : hdrv)
	*strm << hdrtext(h.c_str()) << crlf;

    // Only this text is scanned - the caller of the raw data() overloads is
    // responsible for content that is valid for the server
#ifdef UNICODE
    if (txt) {
	as = wchartoastring(txt);
	body = as;
    }
#else
    if (txt)
	body = txt;
#endif

    if (highbit8(body)) {
	if (can8bit()) {
	    // SMTPUTF8 implies 8BITMIME
	    cte = "8bit";
	} else {
	    size_t hicnt = (size_t)ranges::count_if(body, [](char c) {
		return (uchar)c > 0x7f;
	    });
	    char *out;
	    size_t outsz;

	    if (hicnt * 4 > body.size()) {
		base64encode(body.data(), body.size(), out, outsz);
		cte = "base64";
	    } else {
		qpencode(body.data(), body.size(), out, outsz);
		cte = "quoted-printable";
	    }
	    enc.reset(out);
	    body = { out, outsz };
	}
    }
    if (mime) {
	*strm << "MIME-Version: 1.0" << crlf;
	*strm << "Content-Type: multipart/mixed; boundary=\"" << boundary <<
	    '"' << crlf << crlf <<
	    "This is a multi-part message in MIME format." << crlf << crlf;
	if (txt) {
	    *strm << "--" << boundary << crlf;
	    *strm << "Content-Type: text/plain" << (cte ? "; charset=utf-8" :
		"") << crlf;
	    if (cte)
		*strm << "Content-Transfer-Encoding: " << cte << crlf;
	    strm->write(crlf, 2);
	}
    } else {
	if (cte) {
	    *strm << "MIME-Version: 1.0" << crlf <<
		"Content-Type: text/plain; charset=utf-8" << crlf <<
		"Content-Transfer-Encoding: " << cte << crlf;
	}
	strm->write(crlf, 2);
    }
    // enddata() closes the multipart so attachments can follow the text
    return txt ? stuff(body.data(), body.size()) : strm->good();
}

bool SMTPClient::data(const void *p, size_t sz, const tchar *type,
    const tchar *desc, const tchar *encoding, const tchar *disp,
    const tchar *name) {
    if (mime)
	*strm << "--" << boundary << crlf;
    if (type && *type)
	*strm << "Content-Type: " << noeol(tchartoachar(type)) << crlf;
    if (desc && *desc)
	*strm << "Content-Description: " << hdrtext(desc) << crlf;
    if (encoding && *encoding)
	*strm << "Content-Transfer-Encoding: " <<
	    noeol(tchartoachar(encoding)) << crlf;
    *strm << "Content-Disposition: " << noeol(tchartoachar(disp && *disp ?
	disp : T("inline")));
    if (name && *name) {
	string aname(noeol(tchartoachar(name)));

	if (canutf8() || !highbit8(aname)) {
	    *strm << "; filename=\"";
	    for (char c : aname) {
		if (c == '"' || c == '\\')
		    strm->put('\\');
		strm->put(c);
	    }
	    strm->put('"');
	} else {
	    // RFC 2231 extended parameter value
	    static constexpr const char hex[] = "0123456789ABCDEF";

	    *strm << "; filename*=UTF-8''";
	    for (char ch : aname) {
		uchar c = (uchar)ch;

		if (isalnum(c) || string_view("!#$&+-.^_`|~").contains(ch)) {
		    strm->put(ch);
		} else {
		    strm->put('%');
		    strm->put(hex[c >> 4]);
		    strm->put(hex[c & 15]);
		}
	    }
	}
    }
    *strm << crlf << crlf;
    return stuff(p, sz, true, true);
}

bool SMTPClient::startdata() {
    if (usebdat && ext_chunking && !fstrm && !serial) {
	datasent = true;
	buffer(true);
	return true;
    }

    bool ret = cmd(T("DATA"), nullptr, 354);

    // RFC 2920: the message waits for the 354 so enddata() sends it
    if (pipelined && asyncdata) {
	if (ret)
	    strm = &bstrm;
	datasent = ret;
	return ret;
    }
    if (pipelined) {
	pipelined = false;
	ret = ret && replies();
	if (ret && acceptedv.empty()) {
	    sts = rejectedv.empty() ? T("554 5.5.1 No valid recipients") :
		rejectedv.front().second;
	    ret = false;
	}
	// only a disconnect aborts a DATA accepted for a failed transaction
	if (!ret && !resultsv.empty() && resultsv.back().starts_with(T("354"))) {
	    sock.close();
	    dlogd(Log::mod(T("smtp")), Log::kv(T("action"), T("abort")),
		Log::status(sts));
	}
    }
    datasent = ret;
    return ret;
}

bool SMTPClient::bdat(const void *start, size_t sz, bool last) {
    const tstring c(format(T("BDAT {}{}"), sz, last ? T(" LAST") : T("")));

    if (!ext_chunking && !fstrm) {
	sts = T("550 5.6.7 CHUNKING required but unavailable");
	dlogd(Log::mod(T("smtp")), Log::cmd(c), Log::kv(T("exts"), exts),
	    Log::status(sts));
	return false;
    }
    if (!fits(sz) || !sendcmd(c, nullptr, CMD_NOREPLY, false))
	return false;
    if (start && sz)
	strm->write((const char *)start, (streamsize)sz);
    return last ? finish({}) : sendcmd({}, nullptr, 250, false);
}

bool SMTPClient::sendchunk(bool last) {
    string s = std::move(bstrm).str();

    buffer(false);

    bool ret = bdat(s.data(), s.size(), last);

    s.clear();
    bstrm.str(std::move(s));
    if (ret && !last)
	buffer(true);
    return ret;
}

// Send the buffered message and the data at p as one BDAT chunk, writing p
// to the socket without copying it into the buffer
bool SMTPClient::bigchunk(const void *p, size_t sz, bool dotstuff) {
    const char *s = (const char *)p;
    string buf = std::move(bstrm).str();
    const size_t n = buf.size() + sz + (dotstuff ? barelfs(s, s + sz) : 0) +
	(size_t)(s[sz - 1] == '\n' ? 0 : 2);
    const tstring c(format(T("BDAT {}"), n));
    bool ret;

    buffer(false);
    ret = fits(n) && sendcmd(c, nullptr, CMD_NOREPLY, false);
    if (ret) {
	sstrm.write(buf.data(), (streamsize)buf.size());
	// stuff() leaves dots alone and has nothing buffered to send
	chunked = true;
	ret = stuff(p, sz, dotstuff);
	chunked = false;
	ret = ret && sendcmd({}, nullptr, 250, false);
    }
    buf.clear();
    bstrm.str(std::move(buf));
    if (ret)
	buffer(true);
    return ret;
}

bool SMTPClient::enddata() {
    if (mime)
	*strm << "--" << boundary << "--" << crlf;
    return chunked ? sendchunk(true) : finish(T("."));
}

// RFC 1870: refuse a BDAT message larger than the server accepts before
// sending it
bool SMTPClient::fits(size_t sz) {
    if (!maxsz || (bdatsz += sz) <= maxsz)
	return true;
    sts = T("552 5.3.4 Message size exceeds fixed maximum message size");
    dlogd(Log::mod(T("smtp")), Log::kv(T("size"), bdatsz), Log::kv(T("max"),
	maxsz), Log::status(sts));
    return false;
}

// succeeds if any recipient accepted the message
bool SMTPClient::finish(tstring_view c) {
    return sendend(c) && (nowait || endreply());
}

// send the end of a message; endreply() reads its replies
bool SMTPClient::sendend(tstring_view c) {
    bool ret;

    if (fstrm)
	return sendcmd(c, nullptr, 250, false);
    if (strm == &bstrm) {		// held until the DATA reply
	bstrm.write(".\r\n", 3);
	strm = &sstrm;
	pipelined = serial = false;
	expectv.push_back({ {}, 250, lmtp, bstrm.view().size() });
	return bstrm.good();
    }
    if (!pipelined && !lmtp)
	return sendcmd(c, nullptr, CMD_NOREPLY, false);
    pipelined = true;
    ret = sendcmd(c, nullptr, 250, false);
    pipelined = false;
    if (ret && lmtp)
	expectv.back().delivery = true;	// tally() expands it
    return ret;
}

bool SMTPClient::endreply(void) {
    if (expectv.empty())
	return fstrm || (reply() && code() == 250);
    return replies() && rcptsok();
}

bool SMTPClient::rcptsok(void) {
    if (acceptedv.empty() || (lmtp && rejectedv.size() - refused ==
	acceptedv.size())) {
	sts = rejectedv.empty() ? T("554 5.5.1 No valid recipients") :
	    rejectedv.back().second;
	return false;
    }
    return true;
}

void SMTPClient::recip(const tchar *hdr, const vector<tstring> &v) {
    if (v.empty())
	return;
    *strm << tchartoachar(hdr) << noeol(tstringtoastring(v.front()));
    for (const auto &s : v | views::drop(1))
	*strm << ",\r\n\t" << noeol(tstringtoastring(s));
    strm->write(crlf, 2);
}

// dotstuff also fixes bare LFs and, for DATA, leading dots
bool SMTPClient::stuff(const void *data, size_t sz, bool dotstuff, bool keep) {
    if (!sz)
	return strm->good();
    if (chunked && strm == &bstrm && sz >= BDAT_CHUNK)
	return bigchunk(data, sz, dotstuff);
    if (keep && strm == &bstrm && !chunked) {	// release() sends it
	heldv.emplace_back((const char *)data, bstrm.view().size(), sz,
	    dotstuff);
	return bstrm.good();
    }
    stuffout(*strm, (const char *)data, sz, dotstuff);
    return strm->good() && (!chunked || bstrm.view().size() < BDAT_CHUNK ||
	sendchunk(false));
}

void SMTPClient::stuffout(ostream &os, const char *start, size_t sz, bool
    dotstuff) const {
    const char *end = start + sz;
    const char *p = start, *pp = start;
    const auto scan = chunked ? stuffscan<false> : stuffscan<true>;

    while (dotstuff && (p = scan(p, end, start)) != end) {
	os.write(pp, p - pp);
	os.write(*p == '.' ? ".." : crlf, 2);
	pp = ++p;
    }
    os.write(pp, end - pp);
    if (end[-1] != '\n')
	os.write(crlf, 2);
}

string AsyncSMTPClient::ace(const tchar *name) {
    string s(tstringtoastring(tstring(name)));

    if (ranges::none_of(s, [](char c) { return (uchar)c >= 0x80; }))
	return s;
    return Resolver::domain_to_ace(s);
}

bool AsyncSMTPClient::auth(const tchar *id, const tchar *pass,
    DispatchCallback cb) {
    string aid(tchartoachar(id)), apass(tchartoachar(pass));

    if (!exts_find(T("AUTH "))) {
	// return "success" if server is open and does not allow auth
	caller = cb;
	finish(true);
	return true;
    } else if (exts_find(T(" PLAIN"))) {
	return send(T("AUTH PLAIN"), sasl64('\0' + aid + '\0' + apass).c_str(),
	    235, Phase::Cmd, cb);
    } else if (exts_find(T(" LOGIN"))) {
	secret = sasl64(apass);
	return send(T("AUTH LOGIN"), sasl64(aid).c_str(), 334, Phase::Login,
	    cb);
    }
    return false;
}

bool AsyncSMTPClient::begin(vector<string> &&names, DispatchCallback cb,
    ushort port, uint timeout) {
    if (!dns) {
	sts = T("000 no resolver");
	return false;
    }
    if (names.empty() || ranges::contains(names, string_view())) {
	sts = T("000 invalid host");
	return false;
    }
    hosts = std::move(names);
    caller = cb;
    cport = port;
    cto = timeout;
    hostidx = 0;
    phase = Phase::Greet;
    return true;
}

// a later command of a sequence; the callback runs if it cannot be sent
void AsyncSMTPClient::chain(tstring_view c, const tchar *arg, int retcode,
    Phase p) {
    if (!send(c, arg, retcode, p, caller)) {
	okay = false;
	caller.ready();
    }
}

// process replies as they arrive so completing never blocks
void AsyncSMTPClient::check(bool timedout) {
    int r = fstrm ? 1 : -1;

    if (timedout) {
	(void)waiter.close();
	disconnect();
    } else if (!fstrm) {
	auto &sb = *sstrm.rdbuf();

	for (r = bufreplies(); !r || (r > 0 && held()); r = bufreplies()) {
	    int n;

	    if (r > 0) {		// a reply is in so held bytes follow
		sock.blocking(true);
		if ((r = release()) <= 0) {
		    if (r < 0)
			(void)waiter.close();
		    r = -1;
		    break;
		}
		sock.blocking(false);
		continue;
	    }
	    n = sb.fill();
	    if (n < 0) {		// EOF or error inside a reply
		(void)waiter.close();
		disconnect();
		r = -1;
		break;
	    }
	    if (!n) {
		waiter.readable(Waiter::onread, rtmo == SOCK_INFINITE ?
		    DispatchTimer::DSP_NEVER : rtmo);
		return;
	    }
	}
    }
    waiter.cancel();
    if (!fstrm)
	sock.blocking(true);
    if (phase == Phase::Greet) {
	if (r > 0 && code() == 220) {
	    finish(true);
	} else {			// RFC 5321 5.1: try the next address
	    (void)waiter.close();
	    nextaddr();
	}
	return;
    }
    if (r < 0) {
	dropexpect();
	okay = false;
	secret.clear();
    } else if (phase == Phase::Rcpt) {
	okay = settled() && rejectedv.size() == refused;
    } else if (phase == Phase::Vrfy) {
	okay = settled();
    } else if (phase != Phase::End) {
	next(settled());
	return;
    } else if (expectv.empty()) {
	okay = fstrm || code() == 250;
    } else {
	okay = settled() && rcptsok();
    }
    if (r < 0 || phase != Phase::Rcpt)
	unhold();
    caller.ready();
}

bool AsyncSMTPClient::cmd(tstring_view c, DispatchCallback cb,
    const tchar *arg, int retcode) {
    return send(c, arg, retcode, Phase::Cmd, cb);
}

bool AsyncSMTPClient::connect(const tchar *host, DispatchCallback cb,
    ushort port, uint timeout) {
    return mx(vector<string>{ace(host)}, cb, port, timeout);
}

void AsyncSMTPClient::connected(void) {
    int e = 0;

    if (waiter.reason() == DispatchTimeout) {
	e = ETIMEDOUT;
    } else {
	if (!waiter.getsockopt(SOL_SOCKET, SO_ERROR, e))
	    e = waiter.err();
	if (!e && waiter.error())
	    e = waiter.err() ? waiter.err() : ECONNRESET;
    }
    if (e) {
	sts = T("000 socket connect failed: ") + tstring(tstrerror(e));
	dlogd(Log::mod(T("smtp")), Log::cmd(T("connect")), Log::kv(T("addr"),
	    peer.str()), Log::error(tstrerror(e)));
	nextaddr();
	return;
    }
    reset();
    if (!onconnect()) {
	sts = T("000 socket handshake failed: ") + sock.errstr();
	(void)waiter.close();
	nextaddr();
    } else if (sock.layer()) {
	shake();
    } else {
	greet();
    }
}

bool AsyncSMTPClient::ehlo(const tchar *domain, DispatchCallback cb) {
    return greeting(T("EHLO"), domain, Phase::Ehlo, cb);
}

bool AsyncSMTPClient::enddata(DispatchCallback cb) {
    bool ret;

    nowait = true;
    ret = SMTPClient::enddata();
    nowait = false;
    return ret && wait(cb, Phase::End);
}

void AsyncSMTPClient::finish(bool ok) {
    if (!ok)
	(void)waiter.close();
    okay = ok;
    caller.ready();
}

void AsyncSMTPClient::greet(void) {
    phase = Phase::Greet;
    check(false);
}

bool AsyncSMTPClient::greeting(tstring_view c, const tchar *domain, Phase p,
    DispatchCallback cb) {
    helohost = domain ? domain : Sockaddr::hostname();
    return send(c, helohost.c_str(), 250, p, cb);
}

bool AsyncSMTPClient::helo(const tchar *domain, DispatchCallback cb) {
    return greeting(T("HELO"), domain, Phase::Helo, cb);
}

bool AsyncSMTPClient::lhlo(const tchar *domain, DispatchCallback cb) {
    return greeting(T("LHLO"), domain, Phase::Lhlo, cb);
}

bool AsyncSMTPClient::mx(const tchar *domain, DispatchCallback cb, ushort port,
    uint timeout) {
    if (!begin(vector<string>{ace(domain)}, cb, port, timeout))
	return false;
    if (fstrm) {
	finish(true);
    } else {
	mxdns->lookup({ waiter, Waiter::resolvedmx }, hosts[0]);
    }
    return true;
}

bool AsyncSMTPClient::mx(vector<string> exchangers, DispatchCallback cb,
    ushort port, uint timeout) {
    if (!begin(std::move(exchangers), cb, port, timeout))
	return false;
    if (fstrm)
	finish(true);
    else
	nexthost();
    return true;
}

// every reply to a sequence command is in
void AsyncSMTPClient::next(bool ok) {
    using enum Phase;

    switch (phase) {
    case Ehlo:
	// RFC 5321 3.2: fall back to HELO for a server without ESMTP
	if (!ok && code() / 100 == 5) {
	    chain(T("HELO"), helohost.c_str(), 250, Helo);
	    return;
	}
	[[fallthrough]];
    case Helo:
    case Lhlo:
	if (!ok)
	    break;
	greeted(phase == Ehlo ? T("EHLO") : phase == Lhlo ? T("LHLO") :
	    T("HELO"));
	if (!tlswanted())
	    break;
	if (!exts_find(T("STARTTLS"))) {
	    sts = T("000 STARTTLS not offered");
	    (void)waiter.close();
	    ok = false;
	    break;
	}
	rehello = true;
	chain(T("STARTTLS"), nullptr, 220, Starttls);
	return;
    case Login: {
	const tstring pass(std::move(secret));

	if (!ok)
	    break;
	chain(pass, nullptr, 235, Cmd);
	return;
    }
    case Quit:
	(void)waiter.close();
	ok = ok || code() == 421;
	break;
    case Starttls:
	if (!ok)
	    break;
	dropinput();			// plaintext read ahead of the handshake
	if (tlslayer()) {
	    phase = Tls;
	    shake();
	    return;
	}
	sts = T("000 TLS setup failed");
	(void)waiter.close();
	ok = false;
	break;
    case Xclient:
	// a server that resets the session after XCLIENT replies with a 220
	ok = ok || code() == 220;
	break;
    default:
	break;
    }
    okay = ok;
    caller.ready();
}

void AsyncSMTPClient::nextaddr(void) {
    if (addridx == dns->addresses().size()) {
	nexthost();
	return;
    }
    peer = dns->addresses()[addridx++];
    waiter.connect(peer, cto == SOCK_INFINITE ? DispatchTimer::DSP_NEVER :
	cto);
}

void AsyncSMTPClient::nexthost(void) {
    if (hostidx == hosts.size())
	finish(false);
    else
	dns->lookup({ waiter, Waiter::resolved }, hosts[hostidx++], cport);
}

bool AsyncSMTPClient::rcpt(const tchar *id, DispatchCallback cb,
    const tchar *parms) {
    const bool p = pipelined;
    bool ret;

    refused = rejectedv.size();
    pipelined = true;			// record the reply to read it later
    ret = SMTPClient::rcpt(id, parms);
    pipelined = p;
    return ret && wait(cb, Phase::Rcpt);
}

void AsyncSMTPClient::resolved(void) {
    if (const int e = dns->err(); e) {
	sts = T("000 resolve failed: ") + tstring(tstrerror(e));
	dlogd(Log::mod(T("smtp")), Log::cmd(T("resolve")), Log::kv(T("host"),
	    astringtotstring(hosts[hostidx - 1])), Log::error(tstrerror(e)));
	nexthost();
    } else {
	addridx = 0;
	nextaddr();
    }
}

void AsyncSMTPClient::resolvedmx(void) {
    if (const int e = mxdns->err(); e) {
	sts = T("000 MX lookup failed: ") + tstring(tstrerror(e));
	dlogd(Log::mod(T("smtp")), Log::cmd(T("mx")),
	    Log::error(tstrerror(e)));
	finish(false);
    } else {
	hosts = mxdns->hosts();
	nexthost();
    }
}

bool AsyncSMTPClient::quit(DispatchCallback cb) {
    pipelined = false;
    if (send(T("QUIT"), nullptr, 221, Phase::Quit, cb))
	return true;
    (void)waiter.close();
    return false;
}

bool AsyncSMTPClient::rset(DispatchCallback cb) {
    pipelined = false;
    return send(T("RSET"), nullptr, 250, Phase::Cmd, cb);
}

// cb runs when the reply to c arrives
bool AsyncSMTPClient::send(tstring_view c, const tchar *arg, int retcode,
    Phase p, DispatchCallback cb) {
    if (!sendcmd(c, arg, fstrm ? retcode : CMD_NOREPLY, true))
	return false;
    if (!fstrm)
	expectv.push_back({ {}, retcode, false, strm == &bstrm ?
	    bstrm.view().size() : 0 });
    return wait(cb, p);
}

bool AsyncSMTPClient::vrfy(const tchar *id, DispatchCallback cb,
    const tchar *parms) {
    resultsv.clear();
    if (!fstrm)
	hold();
    if (verify(RFC822Addr(id, true), parms))
	return wait(cb, Phase::Vrfy);
    dropexpect();
    unhold();
    return false;
}

void AsyncSMTPClient::shake(void) {
    using enum Phase;
    int ret = -1;

    if (!waiter.error() && (ret = waiter.handshake(Waiter::onshake, cto ==
	SOCK_INFINITE ? DispatchTimer::DSP_NEVER : cto)) > 0) {
	if (phase != Tls) {
	    greet();
	    return;
	}
	exts.erase();
	ext_8bitmime = ext_chunking = ext_smtputf8 = false;
	if (!rehello)
	    finish(true);
	else if (lmtp)
	    chain(T("LHLO"), helohost.c_str(), 250, Lhlo);
	else
	    chain(T("EHLO"), helohost.c_str(), 250, Ehlo);
    } else if (ret < 0) {
	sts = T("000 TLS handshake failed: ") + (waiter.reason() ==
	    DispatchTimeout ? tstring(T("timeout")) : sock.errstr());
	dlogd(Log::mod(T("smtp")), Log::cmd(T("handshake")), Log::kv(T("addr"),
	    peer.str()), Log::error(sts));
	if (phase == Tls) {
	    finish(false);
	} else {
	    (void)waiter.close();
	    nextaddr();
	}
    }
}

bool AsyncSMTPClient::starttls(DispatchCallback cb) {
    rehello = false;
    return send(T("STARTTLS"), nullptr, 220, Phase::Starttls, cb);
}

bool AsyncSMTPClient::wait(DispatchCallback cb, Phase p) {
    if (!fstrm && (!sstrm.flush() || !sock.blocking(false))) {
	(void)waiter.close();
	disconnect();
	dropexpect();
	unhold();
	return false;
    }
    caller = cb;
    phase = p;
    check(false);
    return true;
}

bool AsyncSMTPClient::xclient(const tchar *xclient_cmd, DispatchCallback cb) {
    return send(T("XCLIENT"), xclient_cmd, 250, Phase::Xclient, cb);
}

static constexpr const tchar *NonASCII = T("Non-ASCII character");

// a local part is quoted unless it is dot-atom text: RFC 5322 atext (alnum and
// !#$%&'*+-/=?^_`{|}~) or UTF-8 separated by single interior dots
static void append_local(tstring &out, tstring_view s) {
    static constexpr tstring_view atext = T("!#$%&'*+-/=?^_`{|}~");
    bool quote = false;

    for (size_t i = 0; i < s.size() && !quote; ++i) {
	tchar c = s[i];

	if (c == '.')
	    quote = i == 0 || i + 1 == s.size() || s[i + 1] == '.';
	else
	    quote = !(isalnum((tuchar)c) || nonascii(c) ||
		atext.contains(c));
    }
    if (!quote) {
	out += s;
	return;
    }
    out += '"';
    for (tchar c : s) {
	if (c == '"' || c == '\\')
	    out += '\\';
	out += c;
    }
    out += '"';
}

void RFC821Addr::parseaddr(const tchar *&input, bool smtputf8) {
    addr.clear();
    domain_buf.clear();
    err.clear();
    local_part.clear();
    utf8 = false;
    while (istspace(*input))
	++input;
    addr.reserve(tstrlen(input));
    if (!scan(input, smtputf8) || !split()) {
	addr.clear();
	domain_buf.clear();
	local_part.clear();
    }
}

// pass 1: copy the address into addr, dropping comments and angle brackets
bool RFC821Addr::scan(const tchar *&input, bool smtputf8) {
    uint angledepth = 0;
    size_t anglelast = tstring::npos;
    // high bit characters are only legal with SMTPUTF8
    auto bad = [&](tchar c) {
	if (!nonascii(c) || smtputf8)
	    return false;
	err = NonASCII;
	return true;
    };

    for (;;) {
	tchar c = *input++;

	if (bad(c))
	    return false;
	switch (c) {
	default: {
	    size_t n = tstrcspn(input, T("\"()<>\\ \t\v\f\r\n"));

	    if (!smtputf8 && highbit(tstring_view(input, n)))
		return fail(NonASCII);
	    addr += c;
	    addr.append(input, n);
	    input += n;
	    break;
	}
	case '"':
	    for (;;) {
		addr += c;
		c = *input++;
		if (c == '\\') {
		    addr += c;
		    c = *input++;
		} else if (c == '"') {
		    addr += c;
		    break;
		}
		if (bad(c))
		    return false;
		if (!c) {
		    --input;
		    return fail(T("Unbalanced '\"'"));
		}
		if (c == '\r' || c == '\n')
		    return fail(T("Invalid character"));
	    }
	    break;
	case '(':
	    for (uint depth = 1; depth;) {
		c = *input++;
		if (c == '(') {
		    ++depth;
		} else if (c == ')') {
		    --depth;
		} else if (c == '\\') {
		    c = *input++;
		}
		if (bad(c))
		    return false;
		if (!c) {
		    --input;
		    return fail(T("Unbalanced '('"));
		}
	    }
	    addr += ' ';
	    break;
	case ')':
	    return fail(T("Unbalanced ')'"));
	case '<':
	    addr.clear();
	    anglelast = tstring::npos;
	    ++angledepth;
	    break;
	case '>':
	    if (!angledepth--)
		return fail(T("Unbalanced '>'"));
	    if (anglelast == tstring::npos)
		anglelast = addr.length();
	    break;
	case '\\':
	    c = *input++;
	    if (bad(c))
		return false;
	    if (c && !istspace(c)) {
		addr += '\\';
		addr += c;
		break;
	    }
	    [[fallthrough]];
	case ' ':
	case '\t':
	case '\v':
	case '\f':
	case '\r':
	case '\n':
	    if (c && angledepth) {
		addr += ' ';
		break;
	    }
	    [[fallthrough]];
	case '\0':
	    --input;
	    if (angledepth)
		return fail(T("Unbalanced '<'"));
	    if (anglelast != tstring::npos)
		addr.erase(anglelast);
	    return true;
	}
    }
}

// pass 2: split addr into local part and domain, stripping any source route
bool RFC821Addr::split() {
    bool saw_colon = false;

    for (size_t pos = 0; pos < addr.length();) {
	tchar c = addr[pos++];

	switch (c) {
	case '@':
	    if (!parsedomain(pos))
		return false;
	    if (pos == addr.length())
		continue;
	    switch (addr[pos++]) {
	    case '@':
		return fail(T("Invalid route address"));
	    case ',':
		if (!local_part.empty())
		    return fail(T("Invalid route address"));
		[[fallthrough]];
	    case ':':
		// Strip route-address
		local_part.clear();
		domain_buf.clear();
		continue;
	    default:
		return fail(T("Invalid domain"));
	    }
	case '"':
	    if (pos == addr.length())
		return fail(T("Unbalanced '\"'"));
	    while ((c = addr[pos++]) != '"') {
		if (pos != addr.length() && c == '\\')
		    c = addr[pos++];
		if (pos == addr.length())
		    return fail(T("Unbalanced '\"'"));
		local_part += c;
	    }
	    continue;
	case '\\':
	    if (pos != addr.length())
		local_part += addr[pos++];
	    continue;
	case ' ':
	case '.': {
	    bool saw_dot = (c == '.');

	    while (pos < addr.length() &&
		((c = addr[pos]) == ' ' || (!saw_dot && c == '.'))) {
		if (c == '.')
		    saw_dot = true;
		++pos;
	    }
	    if (saw_dot || (!local_part.empty() && pos < addr.length() &&
		addr[pos] != '@'))
		local_part += '.';
	    continue;
	}
	case ';':
	    if (saw_colon)
		return fail(T("List:; syntax illegal"));
	    local_part += c;
	    continue;
	case ',':
	    return fail(T("Invalid route address"));
	case ':':
	    saw_colon = true;
	    local_part.clear();
	    continue;
	default: {
	    size_t end = addr.find_first_of(T("@\"\\ .;,:"), pos);

	    if (end == tstring::npos)
		end = addr.length();
	    local_part += c;
	    local_part.append(addr, pos, end - pos);
	    pos = end;
	    continue;
	}
	}
    }
    if (local_part.empty())
	return fail(T("User address required"));
    make_address();
    return true;
}

bool RFC821Addr::parsedomain(size_t &pos) {
    bool sawspace = false;
    size_t esc = 0;			// end of the last escaped character
    auto finish = [&] {
	while (!domain_buf.empty() && domain_buf.size() > esc &&
	    domain_buf.back() == '.')
	    domain_buf.pop_back();
	if (domain_buf.empty())
	    return fail(T("Invalid domain"));
	if (domain_buf[0] == '[')
	    return true;
	for (const auto label : views::split(domain_buf, T('.'))) {
	    if (!label.empty() && (label.front() == '-' ||
		label.back() == '-'))
		return fail(T("Invalid domain"));	// RFC 5321 ldh-str
	}
	return true;
    };

    while (pos < addr.length()) {
	tchar c = addr[pos++];

	switch (c) {
	case '.':
	    if (sawspace) {
		sawspace = false;
		continue;
	    }
	    if (domain_buf.empty() || domain_buf.back() == '.')
		return finish();
	    domain_buf += c;
	    continue;
	case ' ':
	    if (!domain_buf.empty() && domain_buf.back() != '.') {
		domain_buf += '.';
		sawspace = true;
	    }
	    continue;
	case '[':
	    sawspace = false;
	    domain_buf += c;
	    for (;;) {
		if (pos == addr.length())
		    return fail(T("Invalid domain"));
		c = addr[pos++];
		if (c == ']') {
		    domain_buf += c;
		    break;
		}
		if (c == ' ')		// comment placeholder
		    continue;
		if (c == '\\') {
		    if (pos == addr.length())
			return fail(T("Invalid domain"));
		    c = addr[pos++];
		    if (c == '\\' || c == '[' || c == ']')
			domain_buf += '\\';
		}
		domain_buf += c;
	    }
	    continue;
	case '\\':
	    sawspace = false;
	    if (pos == addr.length())
		return fail(T("Invalid domain"));
	    domain_buf += '\\';
	    domain_buf += addr[pos++];
	    esc = domain_buf.size();
	    continue;
	case ':':
	case ',':
	case '@':
	case ';':
	    --pos;
	    return finish();
	default: {
	    size_t end = addr.find_first_of(T(".[\\:,@; "), pos);

	    if (end == tstring::npos)
		end = addr.length();
	    sawspace = false;
	    domain_buf += c;
	    domain_buf.append(addr, pos, end - pos);
	    pos = end;
	    continue;
	}
	}
    }
    return finish();
}

void RFC821Addr::setDomain(const tchar *domain) {
    domain_buf = domain;
    make_address();
}

void RFC821Addr::setLocal(const tchar *local) {
    local_part = local;
    make_address();
}

void RFC821Addr::make_address() {
    addr.clear();
    append_local(addr, local_part);
    if (!domain_buf.empty()) {
	addr += '@';
	addr += domain_buf;
    }
    // only the mailbox and domain determine whether SMTPUTF8 is required
    utf8 = highbit(local_part) || highbit(domain_buf);
}

static tstring_view view(const tchar *p) {
    return p ? tstring_view(p) : tstring_view();
}

// a newline not followed by whitespace ends the header line
static bool eol(const tchar *s) {
    return *s == '\n' && s[1] != ' ' && s[1] != '\t';
}

// note UTF-8 and mask it unless allowed
static tchar maskchar(tchar c, bool smtputf8, bool &seen) {
    if (!nonascii(c))
	return c;
    seen = true;
    return smtputf8 ? c : T('=');
}

uint RFC822Addr::parse(const tchar *addrs, bool smtputf8) {
    size_t len = tstrlen(addrs) + 1;
    tchar *s;
    auto append = [this](const tchar *p, const tchar *r, const tchar *l,
	const tchar *d) {
	entries.emplace_back(view(d), view(l), view(p), view(r));
    };
    auto mailbox = [&](tchar *p, bool hi) {
	for (; hi && *p; ++p)
	    *p = maskchar(*p, smtputf8, utf8);
    };

    entries = std::pmr::vector<Entry>(&arena);
    arena.release();
    s = (tchar *)arena.allocate(len * sizeof (tchar), alignof(tchar));
    memcpy(s, addrs, len * sizeof (tchar));
    utf8 = false;
    for (int tok = ' '; tok;) {
	tchar *d, *m, *n, *phrase, *r;
	bool hi = false;

	// display names and comments may always contain UTF-8
	tok = parse_phrase(s, phrase, T(",@<;:"), true, hi);
	switch (tok) {			// NOLINT NOSONAR
	case ',':
	case '\0':
	case ';':
	    // include local mbox
	    if (*phrase) {
		mailbox(phrase, hi);
		append(nullptr, nullptr, phrase, nullptr);
	    }
	    continue;
	case ':':
	    // ignore group prefix and only return real addresses
	    continue;
	case '@':
	    mailbox(phrase, hi);
	    tok = parse_domain(s, d, n, smtputf8);
	    append(n, nullptr, phrase, d);
	    continue;
	case '<':			// unclosed '<' drops the entry
	    hi = false;			// ignore display name
	    tok = parse_phrase(s, m, T("@>"), smtputf8, hi);
	    if (tok == '@') {
		r = nullptr;
		if (!*m) {
		    *--s = '@';
		    tok = parse_route(s, r, smtputf8);
		    if (tok != ':') {
			while (tok && tok != '>')
			    tok = (int)(uchar)*s++;
			if (tok)
			    append(phrase, r, T(""), T(""));
			continue;
		    }
		    hi = false;
		    tok = parse_phrase(s, m, T("@>"), smtputf8, hi);
		    if (tok != '@') {
			utf8 |= hi;
			if (tok)
			    append(phrase, r, m, T(""));
			continue;
		    }
		}
		utf8 |= hi;
		tok = parse_domain(s, d, n, smtputf8);
		while (tok && tok != '>')
		    tok = (int)(uchar)*s++;
		if (tok)
		    append(phrase, r, m, d);
		continue;		// effectively inserts a comma
	    }
	    utf8 |= hi;
	    if (tok)
		append(phrase, nullptr, m, T(""));
	}
    }
    mask = utf8 && !smtputf8;
    return (uint)entries.size();
}

// copy a phrase or mailbox - hi is set if any high bit characters were seen
int RFC822Addr::parse_phrase(tchar *&in, tchar *&phrase, const tchar
    *specials, bool smtputf8, bool &hi) const {
    tchar c;
    tchar *dst, *src = in;

    skip_whitespace(src);
    phrase = dst = src;
    for (;;) {
	if (skip_whitespace(src))
	    *dst++ = ' ';
	c = eol(src) ? '\0' : *src++;
	if (c == '\"') {
	    while ((c = *src) != 0 && !eol(src)) {
		src++;
		if (c == '\"')
		    break;
		if (c == '\\') {
		    if ((c = *src) == 0)
			break;
		    src++;
		}
		// bare CR/LF would allow header/command injection
		if (c != '\r' && c != '\n')
		    *dst++ = maskchar(c, smtputf8, hi);
	    }
	} else if (!c || tstring_view(specials).contains(c)) {
	    if (dst > phrase && dst[-1] == ' ')
		dst--;
	    *dst = '\0';
	    in = src;
	    break;
	} else {
	    *dst++ = maskchar(c, smtputf8, hi);
	}
    }
    return (int)(uint)c;
}

WARN_PUSH_DISABLE(28182)
int RFC822Addr::parse_domain(tchar *&in, tchar *&dom, tchar *&cmt,
    bool smtputf8) {
    tchar c;
    tchar *dst;
    tchar *src = in;
    // whitespace after a domain character ends the domain unless a dot follows
    bool gap = false;

    cmt = nullptr;
    skip_whitespace(src);
    dom = dst = src;
    for (;;) {
	bool part;

	c = eol(src) ? '\0' : *src++;
	part = nonascii(c) || istalnum(c) || c == '-' || c == '_' || c == '[' ||
	    c == ']' || c == ':';
	if (part && !gap) {
	    *dst++ = maskchar(c, smtputf8, utf8);
	    cmt = nullptr;
	} else if (c == '.') {
	    if (dst > dom && dst[-1] != '.')
		*dst++ = c;
	    gap = false;
	    cmt = nullptr;
	} else if (c == '(') {
	    tchar *cdst;
	    uint cnt = 1;

	    cmt = cdst = src;
	    while (cnt && (c = *src) != 0 && !eol(src)) {
		src++;
		if (c == '(')
		    cnt++;
		else if (c == ')')
		    cnt--;
		else if (c == '\\' && (c = *src) != 0)
		    src++;
		if (cnt)
		    *cdst++ = c;
	    }
	    *cdst = '\0';
	} else if (istspace(c)) {
	    gap = dst > dom && dst[-1] != '.';
	} else {
	    if (part) {
		// c starts the next address
		--src;
		c = ' ';
	    }
	    if (dst > dom && dst[-1] == '.')
		dst--;
	    *dst = '\0';
	    in = src;
	    break;
	}
    }
    return (int)(uint)c;
}
WARN_POP()

int RFC822Addr::parse_route(tchar *&in, tchar *&rte, bool smtputf8) {
    tchar c;
    tchar *dst, *src = in;

    skip_whitespace(src);
    rte = dst = src;
    for (;;) {
	skip_whitespace(src);
	c = *src++;
	if (nonascii(c) || istalnum(c) || c == '-' || c == '[' || c == ']' ||
	    c == ',' || c == '@') {
	    *dst++ = maskchar(c, smtputf8, utf8);
	} else if (c == '.') {
	    if (dst > rte && dst[-1] != '.')
		*dst++ = c;
	} else {
	    while (dst > rte &&
		(dst[-1] == '.' || dst[-1] == ',' || dst[-1] == '@'))
		dst--;
	    *dst = '\0';
	    in = src;
	    break;
	}
    }
    return (int)(uint)c;
}

bool RFC822Addr::skip_whitespace(tchar *&in) {
    tchar *s = in;

    for (tchar c; (c = *s) != 0; ++s) {
	if (c == '(') {
	    uint cmt = 1;

	    ++s;
	    while (cmt && (c = *s) != 0 && !eol(s)) {
		++s;
		if (c == '\\' && *s)
		    ++s;
		else if (c == '(')
		    ++cmt;
		else if (c == ')')
		    --cmt;
	    }
	    --s;
	} else if (!istspace(c) || eol(s)) {
	    break;
	}
    }
    if (s == in)
	return false;
    in = s;
    return true;
}

tstring RFC822Addr::address(uint u, bool n, bool b) const {
    tstring s;

    if (u >= entries.size())
	return s;

    const Entry &e = entries[u];

    s.reserve(e.phrase.size() + e.route.size() + e.local.size() +
	e.domain.size() + 8);
    if (n && !e.phrase.empty()) {
	s += '"';
	for (tchar c : e.phrase) {
	    // phrases may come from comments - never emit bare CR/LF
	    if (c == '\r' || c == '\n')
		continue;
	    if (c == '"' || c == '\\')
		s += '\\';
	    s += c;
	}
	s += T("\" ");
    }
    if (n || b)
	s += '<';
    if (!e.route.empty()) {
	s += e.route;
	s += ':';
    }
    append_local(s, e.local);
    if (!e.domain.empty()) {
	s += '@';
	s += e.domain;
    }
    if (n || b)
	s += '>';
    return s;
}
