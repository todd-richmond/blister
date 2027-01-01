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

#ifndef Thread_h
#define Thread_h

#ifdef _WIN32
#include <process.h>
#include <Windows.h>

typedef HANDLE thread_hdl_t;
typedef DWORD thread_id_t;

#define THREAD_EQUAL(x, y)	((x) == (y))
#define THREAD_FUNC		uint __stdcall
#define THREAD_HDL()		GetCurrentThread()
#define THREAD_ID()		GetCurrentThreadId()
#define THREAD_PAUSE()		YieldProcessor()
#define THREAD_YIELD()		do { if (!SwitchToThread()) Sleep(0); } while (0)

typedef DWORD tlskey_t;

#define tls_init(k)		k = TlsAlloc()
#define tls_free(k)		TlsFree(k)
#define tls_get(k)		TlsGetValue(k)
#define tls_set(k, v)		TlsSetValue(k, (void *)v)

#else

#include <errno.h>
#include <pthread.h>

typedef pthread_t thread_hdl_t;
#if defined(__FreeBSD__)
#include <pthread_np.h>
typedef ulong thread_id_t;
#define THREAD_EQUAL(x, y)	((x) == (y))
#define THREAD_ID()		(thread_id_t)pthread_getthreadid_np()
#elif defined(__OpenBSD__)
typedef pid_t thread_id_t;
#define THREAD_EQUAL(x, y)	((x) == (y))
#define THREAD_ID()		getthrid()
#elif defined(__linux__)
#include <sys/syscall.h>
typedef pid_t thread_id_t;
#define THREAD_EQUAL(x, y)	((x) == (y))
#define THREAD_ID()		(thread_id_t)syscall(__NR_gettid)
#else
typedef pthread_t thread_id_t;
#define THREAD_EQUAL(x, y)	(pthread_equal(x, y) != 0)
#define THREAD_ID()		pthread_self()
#endif

#define INFINITE		((ulong)-1)
#define THREAD_FUNC		void *
#define THREAD_HDL()		pthread_self()
#if defined(__i386__) || defined(__x86_64__)
#define THREAD_PAUSE()		__builtin_ia32_pause()
#elif defined(__ARM_ARCH)
#define THREAD_PAUSE()		asm volatile("yield")
#endif
#define THREAD_YIELD()		sched_yield()

typedef pthread_key_t tlskey_t;

#define tls_init(k)		(ZERO(k), pthread_key_create(&k, NULL))
#define tls_free(k)		pthread_key_delete(k)
#define tls_get(k)		pthread_getspecific(k)
#define tls_set(k, v)		pthread_setspecific(k, v)
#endif

#if defined(__ARM_ARCH)
#define SPIN_LIMIT		128
#elif defined(THREAD_PAUSE)
#define SPIN_LIMIT		64
#else
#define SPIN_LIMIT		0
#endif

#define THREAD_ISSELF(x)	THREAD_EQUAL(x, THREAD_ID())

#ifdef __cplusplus

#include <atomic>
#include <condition_variable>
#ifdef __APPLE__
#include <dispatch/dispatch.h>
#endif
#include <mutex>
#include <semaphore>
#include <set>
#include <shared_mutex>
#include <thread>

#if defined(__APPLE__) && defined(__aarch64__)
inline constexpr size_t CACHELINE_SZ = 128;
#else
inline constexpr size_t CACHELINE_SZ = 64;
#endif

#ifdef THREAD_PAUSE
// exponential spin backoff with constant-fold optimization
__forceinline void spin_backoff(uint &limit, uint spins) {
    for (uint u = 0; u < limit; ++u)
	THREAD_PAUSE();
    if (limit < spins)
	limit += limit;
    else
	THREAD_YIELD();
}

__forceinline void spin_release(bool pause = true, bool = false) {
    if (pause)
	THREAD_PAUSE();
    else
	THREAD_YIELD();
}
#else
__forceinline void spin_backoff(uint &, uint) { THREAD_YIELD(); }

__forceinline void spin_release(bool = true, bool yield = false) {
    if (yield)
	THREAD_YIELD();
}
#endif

/*
 * loads shared libraries and fetches function pointers. Omit the file
 * extension in the constructor
 */
class BLISTER DLLibrary: nocopy {
public:
    explicit DLLibrary(const tchar *dll = nullptr) { open(dll); }
    ~DLLibrary() { close(); }

    explicit operator void *(void) const { return hdl; }
    friend bool operator !(const DLLibrary &dll) { return dll.hdl == nullptr; }

    const tstring &error(void) const { return err; }
    const tstring &name(void) const { return file; }
    bool close(void);
    // forget the handle without unloading: the library stays loaded
    void detach(void) { hdl = nullptr; file.erase(); }
    void *get(const tchar *symbol) const;
    bool open(const tchar *dll);

private:
    tstring err;
    tstring file;
    void *hdl = nullptr;
};

class BLISTER Processor: nocopy {
public:
    static ullong affinity(void);
    static bool affinity(ullong mask);
    static uint count(void) { static const uint n = init(); return n; }

private:
    static uint init(void);
};

// Thread local storage for simple types
template<class C>
class BLISTER ThreadLocal: nocopy {
    static_assert(sizeof (C) <= sizeof (void *) &&
	is_trivially_copyable_v<C>);

public:
    // cppcheck-suppress useInitializationList
    ThreadLocal() { tls_init(key); }
    ~ThreadLocal() { tls_free(key); }

    __forceinline ThreadLocal &operator =(C c) { set(c); return *this; }
    explicit __forceinline operator bool(void) const {
	return tls_get(key) != nullptr;
    }
    explicit __forceinline operator C() const { return get(); }

    __forceinline C get(void) const { return (C)(uintptr_t)tls_get(key); }
    __forceinline void set(const C c) const {
	tls_set(key, (void *)(uintptr_t)c);
    }

protected:
    tlskey_t key;
};

using ThreadLocalFree = void (*)(void *data);

/*
 * Thread synchronization classes
 *
 * Condvar: condition variable around a Lock
 * Lock: unique lock
 * RWLock: shared lock
 * SpinLock: fastest unfair spinning lock
 * SpinRWLock: fast spinning shared lock with r->w tryuplock
 * TicketLock: fastest fair spinning lock
 * UnfairLock: fastest unfair lock
 *
 * RAII locking templates
 */
template<class C, void (C::*LOCK)() = &C::lock, void (C::*UNLOCK)() = &C::unlock>
class BLISTER_TEMPLATE FastLockerTemplate: nocopy {
public:
    explicit __forceinline FastLockerTemplate(C &lock): lck(lock) {
	(lck.*LOCK)();
    }
    __forceinline ~FastLockerTemplate() { (lck.*UNLOCK)(); }

    __forceinline void relock(void) {
	(lck.*UNLOCK)();
	THREAD_YIELD();
	(lck.*LOCK)();
    }

private:
    C &lck;
};

template<class C, void (C::*LOCK)() = &C::lock, void (C::*UNLOCK)() = &C::unlock>
class BLISTER_TEMPLATE FastUnlockerTemplate: nocopy {
public:
    explicit __forceinline FastUnlockerTemplate(C &lock): lck(lock) {
	(lck.*UNLOCK)();
    }
    __forceinline ~FastUnlockerTemplate() { (lck.*LOCK)(); }

private:
    C &lck;
};

template<class C, void (C::*LOCK)() = &C::lock, void (C::*UNLOCK)() = &C::unlock>
class BLISTER_TEMPLATE LockerTemplate: nocopy {
public:
    explicit __forceinline LockerTemplate(C &lock, bool lockit = true):
	lck(lock), locked(lockit) {
	if (LIKELY(lockit))
	    (lck.*LOCK)();
    }
    __forceinline ~LockerTemplate() { if (LIKELY(locked)) (lck.*UNLOCK)(); }

    explicit __forceinline operator bool(void) const { return locked; }

    __forceinline void lock(void) {
	if (LIKELY(!locked)) {
	    (lck.*LOCK)();
	    locked = true;
	}
    }
    __forceinline void relock(void) {
	if (LIKELY(locked)) {
	    (lck.*UNLOCK)();
	    THREAD_YIELD();
	}
	(lck.*LOCK)();
	locked = true;
    }
    __forceinline void unlock(void) {
	if (LIKELY(locked)) {
	    (lck.*UNLOCK)();
	    locked = false;
	}
    }

private:
    C &lck;
    bool locked;
};

using atomic_bit = atomic_flag;

using Lock = mutex;
using FastLocker = FastLockerTemplate<Lock,
    (void (Lock::*)())&Lock::lock,
    (void (Lock::*)())&Lock::unlock>;
using Locker = LockerTemplate<Lock,
    (void (Lock::*)())&Lock::lock,
    (void (Lock::*)())&Lock::unlock>;

using RWLock = shared_mutex;
using FastRLocker = FastLockerTemplate<RWLock, &RWLock::lock_shared,
    &RWLock::unlock_shared>;
using FastWLocker = FastLockerTemplate<RWLock, &RWLock::lock, &RWLock::unlock>;
using RLocker = LockerTemplate<RWLock, &RWLock::lock_shared,
    &RWLock::unlock_shared>;
using WLocker = LockerTemplate<RWLock, &RWLock::lock, &RWLock::unlock>;

class BLISTER SpinLock: nocopy {
public:
    explicit SpinLock(uint lmt = SPIN_LIMIT): spins(Processor::count() == 1 ?
	0 : lmt) {}
    __forceinline void lock(void) {
	// cppcheck-suppress knownConditionTrueFalse
	while (UNLIKELY(!try_lock())) {
	    uint left = spins;

	    do {
		spin_release(left != 0, true);
		left = left ? left - 1 : spins;
	    } while (test_lock());
	}
    }
    __forceinline bool test_lock(void) const {
	return lck.test(memory_order_relaxed);
    }
    __forceinline bool try_lock(void) {
	// cppcheck-suppress knownConditionTrueFalse
	return !lck.test_and_set(memory_order_acquire);
    }
    __forceinline void unlock(void) {
	lck.clear(memory_order_release);
    }

private:
    alignas(CACHELINE_SZ) atomic_bit lck;
    const uint spins;
};

using FastSpinLocker = FastLockerTemplate<SpinLock>;
using FastSpinUnlocker = FastUnlockerTemplate<SpinLock>;
using SpinLocker = LockerTemplate<SpinLock>;

class BLISTER SpinRWLock: nocopy {
public:
    explicit SpinRWLock(uint lmt = SPIN_LIMIT):
	spins(Processor::count() == 1 ? 0 : lmt) {}

    // readers increment optimistically so writer releases must subtract
    __forceinline void downlock(void) {
	state.fetch_sub(WRITE_BIT - 1, memory_order_release);
    }
    __forceinline void lock(void) {
	uint limit = spins > 0;

	while (UNLIKELY(state.fetch_or(WRITE_BIT, memory_order_acquire) &
	    WRITE_BIT)) {
	    do {
		spin_backoff(limit, spins);
	    } while (state.load(memory_order_relaxed) & WRITE_BIT);
	    limit = spins > 0;
	}
	limit = spins > 0;
	while (state.load(memory_order_acquire) & READER_MASK)
	    spin_backoff(limit, spins);
    }
    __forceinline void lock_shared(void) {
	while (UNLIKELY(state.fetch_add(1, memory_order_acquire) &
	    WRITE_BIT)) {
	    uint limit = spins > 0;

	    state.fetch_sub(1, memory_order_relaxed);
	    do {
		spin_backoff(limit, spins);
	    } while (state.load(memory_order_relaxed) & WRITE_BIT);
	}
    }
    __forceinline bool try_lock(void) {
	uint32_t expected = 0;

	return state.compare_exchange_strong(expected, WRITE_BIT,
	    memory_order_acquire, memory_order_relaxed);
    }
    // increment like lock_shared() so racing readers cannot cause failure
    __forceinline bool try_lock_shared(void) {
	if (LIKELY(!(state.fetch_add(1, memory_order_acquire) & WRITE_BIT)))
	    return true;
	state.fetch_sub(1, memory_order_relaxed);
	return false;
    }
    __forceinline bool try_uplock(void) {
	uint32_t expected = 1;

	return state.compare_exchange_strong(expected, WRITE_BIT,
	    memory_order_acquire, memory_order_relaxed);
    }
    __forceinline void unlock(void) {
	state.fetch_sub(WRITE_BIT, memory_order_release);
    }
    __forceinline void unlock_shared(void) {
	state.fetch_sub(1, memory_order_release);
    }

private:
    alignas(CACHELINE_SZ) atomic<uint32_t> state = 0;
    const uint spins;

    static constexpr uint32_t WRITE_BIT = 1U << 31;
    static constexpr uint32_t READER_MASK = WRITE_BIT - 1;
};

using FastSpinRLocker = FastLockerTemplate<SpinRWLock, &SpinRWLock::lock_shared,
    &SpinRWLock::unlock_shared>;
using FastSpinWLocker = FastLockerTemplate<SpinRWLock, &SpinRWLock::lock,
    &SpinRWLock::unlock>;
using SpinRLocker = LockerTemplate<SpinRWLock, &SpinRWLock::lock_shared,
    &SpinRWLock::unlock_shared>;
using SpinWLocker = LockerTemplate<SpinRWLock, &SpinRWLock::lock,
    &SpinRWLock::unlock>;

class TicketLock: nocopy {
public:
    explicit TicketLock(uint lmt = 0): yield(lmt ? lmt :
	Processor::count() / 2) {}
    __forceinline void lock(void) {
	uint32_t ticket = next.fetch_add(1, memory_order_relaxed);
	uint pos;

	while ((pos = ticket - current.load(memory_order_acquire)) != 0)
	    spin_release(LIKELY(pos <= yield), true);
    }
    __forceinline bool try_lock(void) {
	uint32_t n = next.load(memory_order_relaxed);

	return current.load(memory_order_acquire) == n &&
	    next.compare_exchange_strong(n, n + 1,
	    memory_order_acquire, memory_order_relaxed);
    }
    __forceinline void unlock(void) {
	// slight improvement over current.fetch_add(1, memory_order_release);
	current.store(current.load(memory_order_relaxed) + 1,
	    memory_order_release);
    }

private:
    // separate lines so arrivals taking tickets do not disturb spinners
    alignas(CACHELINE_SZ) atomic<uint32_t> current = 0;
    const uint yield;
    alignas(CACHELINE_SZ) atomic<uint32_t> next = 0;
};

using FastTicketLocker = FastLockerTemplate<TicketLock>;
using FastTicketUnlocker = FastUnlockerTemplate<TicketLock>;
using TicketLocker = LockerTemplate<TicketLock>;

class BLISTER UnfairLock: nocopy {
public:
    explicit UnfairLock(uint lmt = SPIN_LIMIT):
	spins(Processor::count() == 1 ? 0 : lmt) {}

    __forceinline void lock(void) {
	uint32_t expected = 0;

	if (UNLIKELY(!state.compare_exchange_strong(expected, 1,
	    memory_order_acquire, memory_order_relaxed)))
	    lock_contended(expected);
    }
    __forceinline bool try_lock(void) {
	uint32_t expected = 0;

	return state.compare_exchange_strong(expected, 1,
	    memory_order_acquire, memory_order_relaxed);
    }
    __forceinline void unlock(void) {
	if (UNLIKELY(state.exchange(0, memory_order_release) != 1))
	    state.notify_one();
    }

private:
    __forceinline void lock_contended(uint32_t expected) {
	for (uint i = 0; i < spins && expected != 2; ++i) {
	    spin_release();
	    if ((expected = state.load(memory_order_relaxed)) == 0 &&
		state.compare_exchange_weak(expected, 1, memory_order_acquire,
		memory_order_relaxed))
		return;
	}
	if (expected == 2 || state.exchange(2, memory_order_acquire) != 0) {
	    do {
		state.wait(2, memory_order_relaxed);
	    } while (state.exchange(2, memory_order_acquire) != 0);
	}
    }

    alignas(CACHELINE_SZ) atomic<uint32_t> state = 0;
    const uint spins;
};

using FastUnfairLocker = FastLockerTemplate<UnfairLock>;
using UnfairLocker = LockerTemplate<UnfairLock>;

class BLISTER Condvar: nocopy {
public:
    explicit Condvar(Lock &lck): lock(lck) {}

    __forceinline void broadcast(void) { cv.notify_all(); }
    __forceinline void set(uint count = 1) {
	while (count--)
	    cv.notify_one();
    }
    __forceinline bool wait(ulong msec = INFINITE) {
	unique_lock ulck(lock, adopt_lock);
	bool ret = true;

	if (msec == INFINITE)
	    cv.wait(ulck);		// NOSONAR
	else
	    ret = cv.wait_for(ulck, chrono::milliseconds(msec)) !=
		cv_status::timeout;	// NOSONAR
	ulck.release();
	return ret;
    }

protected:
    Lock &lock;
    condition_variable cv;
};

#ifdef __APPLE__
// libc++ timed semaphore waits can sleep through a release for milliseconds
template<class C>
class BLISTER TimedSemaphore: nocopy {
public:
    explicit TimedSemaphore() {
	while (!(sem = dispatch_semaphore_create(0)))
	    THREAD_YIELD();
    }
#if !OS_OBJECT_USE_OBJC_RETAIN_RELEASE
    ~TimedSemaphore() { dispatch_release(sem); }
#endif

    void acquire(void) { dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER); }
    static constexpr ptrdiff_t max(void) noexcept { return C::max(); }
    void release(ptrdiff_t count = 1) {
	for (; count > 0; --count)
	    dispatch_semaphore_signal(sem);
    }
    bool try_acquire(void) noexcept {
	return !dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW);
    }
    bool try_acquire_for(ulong msec) {
	if (msec == INFINITE || msec > INT64_MAX / NSEC_PER_MSEC) {
	    acquire();
	    return true;
	}
	return wait((int64_t)(msec * NSEC_PER_MSEC));
    }
    template<class Rep, class Period>
    bool try_acquire_for(const chrono::duration<Rep, Period> &timeout) {
	using Wide = conditional_t<is_integral_v<Rep>, __int128_t, double>;
	const chrono::duration<Wide, Period> t(timeout);

	if (t.count() <= 0)
	    return try_acquire();
	if (t >= chrono::nanoseconds::max())
	    return try_acquire_for(INFINITE);
	return wait(chrono::ceil<chrono::nanoseconds>(t).count());
    }
    template<class Clock, class Duration>
    bool try_acquire_until(const chrono::time_point<Clock, Duration> &due) {
	const auto now = Clock::now();

	return due <= now ? try_acquire() : try_acquire_for(due - now);
    }

private:
    bool wait(int64_t ns) {
	return !dispatch_semaphore_wait(sem, ns ?
	    dispatch_time(DISPATCH_TIME_NOW, ns) : DISPATCH_TIME_NOW);
    }

    dispatch_semaphore_t sem;
};

#else

template<class C>
class BLISTER TimedSemaphore: public C, nocopy {
public:
    explicit TimedSemaphore(): C(0) {}

    using C::acquire;
    using C::release;
    using C::try_acquire;
    using C::try_acquire_for;
    __forceinline bool try_acquire_for(ulong msec) {
	if (UNLIKELY(msec == INFINITE)) {
	    this->acquire();
	    return true;
	}
	return this->try_acquire_for(chrono::milliseconds(msec));
    }
};
#endif

using FastSemaphore = TimedSemaphore<binary_semaphore>;
using Semaphore = TimedSemaphore<counting_semaphore<>>;

// semaphore with tracking counter
class BLISTER CountedSemaphore: nocopy {
public:
    CountedSemaphore() = default;

    explicit __forceinline operator bool(void) const { return waiting() != 0; }

    __forceinline void acquire(void) {
	if (UNLIKELY(cnt.fetch_sub(1, memory_order_acq_rel) <= 0))
	    sema4.acquire();
    }
    // wake only current waiters so a racing timeout cannot leave a permit
    __forceinline uint broadcast(void) {
	int_fast32_t c = cnt.load(memory_order_relaxed);

	do {
	    if (c >= 0)
		return 0;
	} while (!cnt.compare_exchange_weak(c, 0, memory_order_acq_rel,
	    memory_order_relaxed));
	sema4.release(-c);
	return (uint)-c;
    }
    __forceinline uint release(uint count = 1) {
	int_fast32_t c;
	uint wake;

	if (UNLIKELY(!count))
	    return 0;
	c = cnt.fetch_add((int_fast32_t)count, memory_order_acq_rel);
	if (LIKELY(c >= 0))
	    return count;
	wake = min((uint)-c, count);
	sema4.release(wake);
	return count - wake;
    }
    __forceinline bool try_acquire(void) {
	int_fast32_t c = cnt.load(memory_order_acquire);

	while (LIKELY(c > 0)) {
	    if (LIKELY(cnt.compare_exchange_weak(c, c - 1,
		memory_order_acq_rel, memory_order_acquire)))
		return true;
	}
	return false;
    }
    __forceinline bool try_acquire_for(ulong msec) {
	int_fast32_t c = cnt.fetch_sub(1, memory_order_acq_rel);

	if (LIKELY(c > 0))
	    return true;
	if (LIKELY(sema4.try_acquire_for(msec)))
	    return true;
	do {
	    c = cnt.load(memory_order_acquire);
	    if (LIKELY(c >= 0))
		break;
	} while (!cnt.compare_exchange_weak(c, c + 1, memory_order_acq_rel,
	    memory_order_acquire));
	if (LIKELY(c < 0))
	    return false;
	sema4.acquire();
	return true;
    }
    __forceinline uint waiting(void) const {
	int_fast32_t c = cnt.load(memory_order_acquire);

	return c < 0 ? (uint)-c : 0;
    }

private:
    atomic_int_fast32_t cnt = 0;
    Semaphore sema4;
};

// LIFO semaphore useful for thread pools
class BLISTER LifoSemaphore: nocopy {
public:
    LifoSemaphore() = default;
    ~LifoSemaphore();

    enum WaitResult: uint { Cancelled, Released, Timeout };

    explicit __forceinline operator bool(void) const {
	return waiters.load(memory_order_acquire) != 0;
    }

    __forceinline void acquire(uint spin = 0) {
	(void)wait(INFINITE, spin, NoCancel());
    }
    __forceinline uint broadcast(void) { return (uint)-1 - release((uint)-1); }
    __forceinline uint release(uint count = 1) {
	uint spins = 0;

	while (LIKELY(count)) {
	    Node *n = waitstack.pop();
	    uint s;

	    if (UNLIKELY(!n)) {
		if (LIKELY(!waiters.load(memory_order_seq_cst)))
		    return count;
		spin_release(LIKELY(spins++ < 128), true);
		continue;
	    }
	    spins = 0;
	    s = n->state.exchange(TAKEN, memory_order_acq_rel);
	    if (LIKELY(s == PENDING)) {
		waiters.fetch_sub(1, memory_order_acq_rel);
		--count;
		n->sema4.release();
	    } else {
		freelist.push(n);
	    }
	}
	return 0;
    }
    __forceinline bool try_acquire(void) { return false; }  // NOSONAR
    __forceinline bool try_acquire_for(ulong msec, uint spin = 0) {
	return wait(msec, spin, NoCancel()) == Released;
    }
    // cancel() checked after registering as release() drops unwaited wakeups
    template<class P>
    __forceinline WaitResult wait(ulong msec, uint spin, P cancel) {
	Node *n = freelist.pop();

	if (UNLIKELY(!n)) {
	    Node *a;

	    while ((n = new(nothrow) Node()) == nullptr)
		THREAD_YIELD();
	    a = allnodes.load(memory_order_relaxed);
	    do {
		n->allnext = a;
	    } while (!allnodes.compare_exchange_weak(a, n,
		memory_order_release, memory_order_relaxed));
	}
	n->state.store(PENDING, memory_order_relaxed);
	waiters.fetch_add(1, memory_order_seq_cst);
	waitstack.push(n);
	if (UNLIKELY(cancel()))
	    return unwait(n) ? Cancelled : Released;
	for (uint u = 0; u < spin; ++u) {
	    if (UNLIKELY(n->sema4.try_acquire())) {
		freelist.push(n);
		return Released;
	    }
	    spin_release();
	}
	if (LIKELY(n->sema4.try_acquire_for(msec))) {
	    freelist.push(n);
	    return Released;
	}
	return unwait(n) ? Timeout : Released;
    }
    __forceinline uint waiting(void) const {
	return (uint)waiters.load(memory_order_acquire);
    }

private:
    enum : uint { CANCELLED, PENDING, TAKEN };

    struct NoCancel {	// a lambda is a call in debug builds
	__forceinline bool operator ()(void) const { return false; }
    };

    // cacheline aligned so spinning waiters do not share with releasers
    struct alignas(CACHELINE_SZ) Node {
	Node *allnext = nullptr;
	atomic<Node *> next = nullptr;
	FastSemaphore sema4;
	atomic<uint> state = TAKEN;
    };

    /*
     * ABA-safe Treiber stack. Head = pointer >> alignment bits + pop count
     * tag (22 bits for 48-bit pointers, 64-byte Nodes); ARM64 uses 128 bits as
     * pointer tags (MTE, HWASan) fill the top byte. Only pops tag: a head can
     * only regain a node with a new next via a pop
     */
    template<class N>
    class TaggedStack: nocopy {
#if defined(__aarch64__) || defined(_M_ARM64)
	struct alignas(16) Head {
	    N *ptr;
	    uint64_t tag;
	};

	static __forceinline Head bump(N *p, Head old) {
	    return { p, old.tag + 1 };
	}
	static __forceinline Head pack(N *p, Head old) {
	    return { p, old.tag };
	}
	static __forceinline N *unpack(Head h) { return h.ptr; }
#else
	using Head = uint64_t;
	static_assert(atomic<Head>::is_always_lock_free);

	static constexpr uint LOW = (uint)countr_zero(alignof(N));
	static constexpr uint SHIFT = (sizeof(N *) == 8 ? 48 : 32) - LOW;
	static constexpr Head ONE = (Head)1 << SHIFT;
	static constexpr Head PMASK = ONE - 1;

	static __forceinline Head bump(N *p, Head old) {
	    return pack(p, old + ONE);
	}
	static __forceinline Head pack(N *p, Head old) {
	    return (Head)(uintptr_t)p >> LOW | (old & ~PMASK);
	}
	static __forceinline N *unpack(Head h) {
	    return (N *)(uintptr_t)((h & PMASK) << LOW);
	}
#endif
	atomic<Head> head;

    public:
	__forceinline N *pop(void) {
	    Head old = head.load(memory_order_acquire);
	    N *p;

	    while ((p = unpack(old)) != nullptr) {
		if (head.compare_exchange_weak(old, bump(p->next.load(
		    memory_order_relaxed), old), memory_order_acquire,
		    memory_order_acquire))
		    return p;
	    }
	    return nullptr;
	}
	// pop n only if on top; caller owns n so it cannot be re-pushed
	__forceinline bool pop_if(N *n) {
	    Head old = head.load(memory_order_relaxed);

	    while (unpack(old) == n) {
		if (head.compare_exchange_weak(old, bump(n->next.load(
		    memory_order_relaxed), old), memory_order_acquire,
		    memory_order_relaxed))
		    return true;
	    }
	    return false;
	}
	__forceinline void push(N *n) {
	    Head old = head.load(memory_order_relaxed);

	    do {
		n->next.store(unpack(old), memory_order_relaxed);
	    } while (!head.compare_exchange_weak(old, pack(n, old),
		memory_order_release, memory_order_relaxed));
	}
	__forceinline N *top(void) const {
	    return unpack(head.load(memory_order_acquire));
	}
    };

    alignas(CACHELINE_SZ) atomic<Node *> allnodes { nullptr };
    alignas(CACHELINE_SZ) TaggedStack<Node> freelist;
    alignas(CACHELINE_SZ) atomic_uint_fast32_t waiters { 0 };
    alignas(CACHELINE_SZ) TaggedStack<Node> waitstack;

    // cancel a wait or consume an in-flight release; a top node is unlinked
    // for reuse, others are marked cancelled for release() to recycle
    __forceinline bool unwait(Node *n) {
	uint s = PENDING;

	if (LIKELY(waitstack.pop_if(n))) {
	    waiters.fetch_sub(1, memory_order_acq_rel);
	    freelist.push(n);
	    return true;
	}
	if (LIKELY(n->state.compare_exchange_strong(s, CANCELLED,
	    memory_order_acq_rel, memory_order_acquire))) {
	    waiters.fetch_sub(1, memory_order_acq_rel);
	    return true;
	}
	n->sema4.acquire();
	freelist.push(n);
	return false;
    }
};

inline void msleep(ulong msec) {
    this_thread::sleep_for(chrono::milliseconds(msec));
}

#ifdef _WIN32

class BLISTER Event: nocopy {
public:
    explicit Event(bool manual = false, bool set = false, const tchar *name =
	nullptr) { open(manual, set, name); }
    ~Event() { close(); }

    __forceinline explicit operator HANDLE(void) const { return hdl; }
    __forceinline HANDLE handle(void) const { return hdl; }

    bool close(void) {
	HANDLE h = hdl;

	hdl = nullptr;
	return h ? CloseHandle(h) != 0 : true;
    }
    bool open(bool manual = false, bool set = false, const tchar *name =
	nullptr) {
	close();
	return (hdl = CreateEvent(NULL, manual, set, name)) != nullptr;
    }
    __forceinline bool reset(void) const { return ResetEvent(hdl) != 0; }
    __forceinline bool set(void) const { return SetEvent(hdl) != 0; }
    __forceinline bool wait(ulong msec = INFINITE) const {
	return WaitForSingleObject(hdl, msec) != WAIT_TIMEOUT;
    }

protected:
    HANDLE hdl = nullptr;
};

class BLISTER SharedSemaphore: nocopy {
public:
    explicit SharedSemaphore(const tchar *name = nullptr, uint init = 0) {
	if (init != (uint)-1)
	    open(name, init);
    }
    ~SharedSemaphore() { close(); }

    __forceinline explicit operator HANDLE(void) const { return hdl; }
    __forceinline HANDLE handle(void) const { return hdl; }

    bool close(void) {
	HANDLE h = hdl;

	hdl = nullptr;
	return h == nullptr || CloseHandle(h) != 0;
    }
    bool open(const tchar *name, uint init, bool exclusive = false) {
	close();
	hdl = CreateSemaphore(NULL, (LONG)init, LONG_MAX, name);
	if (hdl == nullptr && !exclusive)
	    hdl = OpenSemaphore(SEMAPHORE_ALL_ACCESS, 0, name);
	return hdl != nullptr;
    }
    __forceinline bool set(uint cnt = 1) const {
	return ReleaseSemaphore(hdl, (LONG)cnt, NULL) != 0;
    }
    __forceinline bool trywait(void) const {
	return WaitForSingleObject(hdl, 0) == WAIT_OBJECT_0;
    }
    __forceinline bool wait(ulong msec = INFINITE) const {
	return WaitForSingleObject(hdl, msec) == WAIT_OBJECT_0;
    }

protected:
    HANDLE hdl = nullptr;
};

class BLISTER Process: nocopy {
public:
    explicit Process(HANDLE hproc): hdl(hproc) {}
    ~Process() { if (hdl) CloseHandle(hdl); }

    static int argc;
    static tchar **argv;
    static tchar **envv;
    static Process self;

    explicit operator HANDLE(void) const { return hdl; }
    bool mask(DWORD_PTR m) const {
	return SetProcessAffinityMask(hdl, m) != 0;
    }
    static tstring cmdline(const tchar * const *args);
    static Process start(const tchar * const *args, const int *fds =
	nullptr);

private:
    HANDLE hdl;
};

#else

#include <sys/ipc.h>
#include <sys/sem.h>

class BLISTER SharedSemaphore: nocopy {
public:
    explicit SharedSemaphore(const tchar *name = nullptr, uint init = 0) {
	open(name, init);
    }
    ~SharedSemaphore() { close(); }

    __forceinline explicit operator int(void) const { return hdl; }
    __forceinline int get(void) const { return semctl(hdl, 0, GETVAL); }
    __forceinline int handle(void) const { return hdl; }

    bool close(void) { return true; }			// NOSONAR
    bool erase(void) {
	int h = hdl;

	hdl = -1;
	return h == -1 || semctl(h, 0, IPC_RMID) == 0;
    }
    bool open(const tchar *name = nullptr, uint init = 0, bool excl = false);
    bool set(uint cnt = 1);
    __forceinline bool trywait(void) {			// NOSONAR
	sembuf op;

	op.sem_num = 0;
	op.sem_op = -1;
	op.sem_flg = IPC_NOWAIT;
	return semop(op);
    }
    bool wait(ulong msec = INFINITE);			// NOSONAR

protected:
    int hdl = -1;

    __forceinline bool semop(sembuf &op) {		// NOSONAR
	do {
	    if (LIKELY(!::semop(hdl, &op, 1)))
		return true;
	} while (errno == EINTR);
	return false;
    }
};

#endif

// Fast reference counter class
class BLISTER RefCount: nocopy {
public:
    explicit RefCount(uint init = 1): cnt(init) {}

    explicit __forceinline operator bool(void) const { return referenced(); }
    __forceinline bool referenced(void) const {
	return cnt.load(memory_order_relaxed) != 0;
    }

    __forceinline void reference(void) {
	cnt.fetch_add(1, memory_order_relaxed);
    }
    // only the final release needs acquire; load not fence as tsan skips fences
    __forceinline bool release(void) {
	if (LIKELY(cnt.fetch_sub(1, memory_order_release) != 1))
	    return false;
	(void)cnt.load(memory_order_acquire);
	return true;
    }

private:
    atomic_uint cnt;
};

// Thread routines
class Thread;
class ThreadGroup;

using ThreadRoutine = int (*)(void *userdata);

enum ThreadState: uint8_t { Init, Running, Terminated };

/*
 * manage OS native threads. ~Thread() waits for a started OS thread, so it must
 * not run on that thread. A wrapped thread is never joined except by wait()
 */
class BLISTER Thread: nocopy {
public:
    explicit Thread(thread_hdl_t handle, ThreadGroup *tg = nullptr) noexcept;
    Thread() = default;
    virtual ~Thread();

    static Thread MainThread;

    // Thread started by start() that is running the caller or nullptr
    static Thread *current(void);

    int exitStatus(void) const { return retval; }
    thread_hdl_t getHandle(void) const { return hdl; }
    thread_id_t getId(void) const { return id.load(memory_order_acquire); }
    ThreadState getState(void) const {
	return state.load(memory_order_acquire);
    }
    ThreadGroup *getThreadGroup(void) const { return group; }
    bool running(void) const { return getState() == Running; }
    bool terminated(void) const { return getState() == Terminated; }

    explicit operator thread_hdl_t(void) const { return hdl; }
    // wrapped and idle Threads have no id so only match themselves
    friend bool operator ==(const Thread &a, const Thread &b) {
	thread_id_t tid = a.getId();

	return &a == &b || (tid != NOID && THREAD_EQUAL(tid, b.getId()));
    }

    bool priority(int pri = 0);			// -20 -> 20
    bool start(uint stacksz = 0, ThreadGroup *tg = nullptr);
    bool start(ThreadRoutine main, void *data = nullptr, uint stacksz = 0,
	ThreadGroup *tg = nullptr);
    bool stop(void);
    bool wait(ulong timeout = INFINITE);
    static void thread_cleanup(void *data, ThreadLocalFree func);

protected:
    void end(int ret = 0);
    virtual int onStart(void) { return -1; }
    virtual void onStop(void) {}

private:
    static inline const thread_id_t NOID = (thread_id_t)-1;

    void *argument = nullptr;
    Condvar cv { lck };
    ThreadGroup *group = nullptr;
    thread_hdl_t hdl {};
    atomic<thread_id_t> id { NOID };
    mutable Lock lck;
    ThreadRoutine main = nullptr;
    int retval = 0;
    bool joining = false;		// a wrapped thread may only be joined once
    FastSemaphore started;
    atomic<ThreadState> state { Init };

    void clear(void);
    bool launch(uint stacksz);
    void reap(void);
    void setState(ThreadState s) { state.store(s, memory_order_release); }
    static int init(void *thisp);
    static THREAD_FUNC thread_init(void *thisp);

    friend class ThreadGroup;
};

/*
 * manage a group of one or more, possibly dissimilar threads. A group must
 * outlive its member Threads unless wait() returned them or remove() dropped
 * them. Members must not be destroyed or restarted while another thread is in
 * the group's wait() or destructor, which join and then detach them
 */
class BLISTER ThreadGroup: nocopy {
public:
    ThreadGroup() = default;
    virtual ~ThreadGroup();

    static ThreadGroup MainThreadGroup;

    const Thread &getMainThread(void) const { return master; }
    size_t size(void) const { Locker lkr(cvlck); return threads.size(); }

    void priority(int pri = 0);
    void remove(Thread &thread);
    bool start(uint stacksz = 0);
    void stop(void);
    // only the caller may delete returned Thread
    Thread *wait(ulong msec = INFINITE, bool all = false);
    bool waitForMain(ulong msec = INFINITE) { return master.wait(msec); }

    static ThreadGroup *add(Thread &thread, ThreadGroup *tg = nullptr);

protected:
    void notify(const Thread &thread);
    virtual int onStart(void) { return -1; }
    virtual void onStop(void) {}

private:
    Condvar cv { cvlck };
    mutable Lock cvlck;
    const Thread *pinned = nullptr;
    set<Thread *> threads;
    // last since it is destroyed first and its destructor uses the above
    Thread master;

    template<class F> void control(F func);
    static int init(void *thisp);
    static ThreadGroup *resolve(ThreadGroup *tg);
    friend class Thread;
};

// Thread local class instances deleted when their thread exits
template<class C> class BLISTER_TEMPLATE ThreadLocalClass: nocopy {
public:
    // cppcheck-suppress useInitializationList
    ThreadLocalClass() { tls_init(key); }
    ~ThreadLocalClass() { tls_free(key); }

    __forceinline C &operator *(void) const { return get(); }
    __forceinline C *operator ->(void) const { return &get(); }
    void erase(void) const {
	C *c = (C *)tls_get(key);

	tls_set(key, 0);
	Thread::thread_cleanup(c, nullptr);
    }
    __forceinline C &get(void) const {
	C *c = (C *)tls_get(key);

	if (UNLIKELY(!c))
	    c = allocate();
	return *c;
    }
    __forceinline void set(C *c) const { tls_set(key, c); }

protected:
    tlskey_t key;

    __noinline C *allocate(void) const {
	C *c = new C;

	tls_set(key, c);
	Thread::thread_cleanup(c, cleanup);
	return c;
    }
    static void cleanup(void *data) { delete (C *)data; }
};

#endif
#endif // Thread_h
