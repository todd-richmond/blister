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
#ifndef ResourcePool_h
#define ResourcePool_h

#include <algorithm>
#include <climits>
#include <concepts>
#include <memory>
#include <variant>
#include <vector>
#include "Dispatch.h"

/*
 * pools of lazily created resources, each shared by 1..maxcount users and
 * constructed outside the pool lock. lock() waits until all are idle and
 * blocks getters until unlock(); its holder may only release() or unlock()
 */
template<default_initializable C, class D, class CV>
class BLISTER_TEMPLATE ResourcePoolBase: nocopy {
public:
    [[nodiscard]] C *allocate(void) {
	FastLocker lkr(lk);

	while (locked)
	    change.wait();
	return pool.size() + pending < lmt ? create() : nullptr;
    }
    [[nodiscard]] vector<C *> all(bool lockit = true, bool hold = false) {
	vector<C *> ret;
	FastLocker lkr(lk);

	if (lockit)
	    drain();
	ret.reserve(pool.size());
	for (Entry &e : pool)
	    ret.push_back(hold ? take(e) : e.obj.get());
	return ret;
    }
    void clear(uint cnt = UINT_MAX) {
	vector<Entry> dead;
	FastLocker lkr(lk);

	reap(cnt, 0, dead);
    }
    uint limit(void) const {
	FastLocker lkr(lk);

	return lmt;
    }
    void limit(uint lim) {
	vector<Entry> dead;		// cppcheck-suppress variableScope
	FastLocker lkr(lk);
	const uint old = exchange(lmt, lim);

	if (lim < old)
	    reap(UINT_MAX, lim, dead);
	else if (lim > old && !locked)
	    self().grown(lim - old);
    }
    void lock(void) {
	FastLocker lkr(lk);

	drain();
    }
    void release(const C *p) {
	FastLocker lkr(lk);
	iterator it = find(p);

	--it->inuse;
	--used;
	if (locked)
	    change.broadcast();
	else
	    self().wake(it);
    }
    uint size(void) const {
	FastLocker lkr(lk);

	return (uint)pool.size();
    }
    void unlock(void) {
	FastLocker lkr(lk);

	unblock();
    }

protected:
    struct Entry {
	[[no_unique_address]] CV cv;
	uint inuse = 0;
	unique_ptr<C> obj;
    };
    using iterator = vector<Entry>::iterator;

    ResourcePoolBase(uint lim, uint maxcount): maxuse(maxcount), lmt(lim) {
	if (UNLIKELY(!maxcount))
	    abort();
    }

    // lk held: take prefer while pooled, else any. On failure, it is the
    // entry to wait on if prefer is still set, else wait for any
    C *acquire(const C *&prefer, iterator &it) {
	if (prefer) {
	    it = find(prefer);
	    if (it != pool.end())
		return !locked && it->inuse < maxuse ? take(*it) : nullptr;
	    prefer = nullptr;
	}
	return grab();
    }
    iterator find(const C *p) {
	return ranges::find(pool, p, [](const Entry &e) {
	    return e.obj.get();
	});
    }

    Condvar change { lk };
    mutable Lock lk;
    bool locked = false;
    const uint maxuse;
    vector<Entry> pool;

private:
    // lk held but released while constructing: returns the new resource, taken
    C *create(void) {
	++pending;
	lk.unlock();

	unique_ptr<C> obj = make_unique<C>();
	CV cv = self().newcv();

	lk.lock();
	--pending;

	C *p = take(pool.emplace_back(std::move(cv), 0U, std::move(obj)));

	if (locked)
	    change.broadcast();
	else
	    self().created();
	return p;
    }
    // lk held: lock once free, then await creators and, if idle, users
    void drain(bool idle = true) {
	while (locked)
	    change.wait();
	locked = true;
	while (pending || (idle && used))
	    change.wait();
    }
    // any resource with capacity, round-robin; null if locked or full
    C *grab(void) {
	if (locked)
	    return nullptr;

	const size_t n = pool.size();
	size_t i = cursor < n ? cursor : 0;

	for (size_t k = 0; k < n; ++k) {
	    if (pool[i].inuse < maxuse) {
		cursor = i + 1;
		return take(pool[i]);
	    }
	    if (++i == n)
		i = 0;
	}
	return n + pending < lmt ? create() : nullptr;
    }
    CV newcv(void) { return {}; }
    // remove up to cnt entries, waiting without allowing reacquisition
    void reap(uint cnt, size_t keep, vector<Entry> &dead) {
	drain(false);
	cnt = (uint)min<size_t>(cnt, pool.size() > keep ? pool.size() - keep :
	    0);
	while (cnt) {
	    for (Entry &e : pool) {
		if (cnt && !e.inuse) {
		    self().reaping(e);
		    dead.push_back(std::move(e));
		    --cnt;
		}
	    }
	    erase_if(pool, [](const Entry &e) { return !e.obj; }); // moved
	    if (cnt)
		change.wait();
	}
	unblock();
    }
    void reaping(Entry &) {}
    D &self(void) { return static_cast<D &>(*this); }
    C *take(Entry &e) {
	++e.inuse;
	++used;
	return e.obj.get();
    }
    void unblock(void) {
	locked = false;
	change.broadcast();
	self().unblocked();
    }

    size_t cursor = 0;
    uint lmt;
    uint pending = 0;
    uint used = 0;
};

template<default_initializable C>
class BLISTER_TEMPLATE ResourcePool: public ResourcePoolBase<C, ResourcePool<C>,
    monostate> {
public:
    explicit ResourcePool(uint lim = 32, uint maxcount = 1): Base(lim,
	maxcount) {}
    ~ResourcePool() { this->clear(); }

    [[nodiscard]] C *get(void) { return getsticky(nullptr); }
    // waits for prefer while it is still pooled, else gets any resource
    [[nodiscard]] C *getsticky(const C *prefer) {
	FastLocker lkr(this->lk);
	typename Base::iterator it;

	for (;;) {
	    if (C *p = this->acquire(prefer, it))
		return p;
	    if (prefer) {
		++sticky;
		this->change.wait();
		--sticky;
	    } else {
		avail.wait();
	    }
	}
    }

private:
    using Base = ResourcePoolBase<C, ResourcePool, monostate>;

    void created(void) {
	if (this->maxuse > 1)
	    avail.broadcast();
    }
    void grown(uint) { avail.broadcast(); }
    void unblocked(void) { avail.broadcast(); }
    void wake(Base::iterator) {
	if (sticky)
	    this->change.broadcast();
	avail.set();
    }

    Condvar avail { this->lk };
    uint sticky = 0;

    friend Base;
};

template<default_initializable C>
class BLISTER_TEMPLATE AsyncResourcePool: public ResourcePoolBase<C,
    AsyncResourcePool<C>, unique_ptr<AsyncCondvar>> {
public:
    // Waiters must be destroyed before the pool
    class BLISTER_TEMPLATE Waiter: public AsyncCondvar::Waiter {
    public:
	explicit Waiter(AsyncResourcePool &p): AsyncCondvar::Waiter(p.acv),
	    pool(p) {}
	Waiter(AsyncResourcePool &p, DispatchObj &parent):
	    AsyncCondvar::Waiter(p.acv, parent), pool(p) {}
	~Waiter() override { Waiter::cancel(); }

	// pass on a wakeup this waiter received but did not consume
	void cancel(void) override {
	    const bool linked = unwait();

	    DispatchObj::cancel();

	    FastLocker lkr(pool.lk);

	    if (exchange(queued, false) && !linked)
		pool.wake(prefer ? pool.find(prefer) : pool.pool.end());
	}

	void get(DispatchObjCB cb, DispatchObj &co, C *&retp) {
	    begin(cb, co, retp, nullptr);
	}
	void getsticky(DispatchObjCB cb, DispatchObj &co, C *&retp) {
	    begin(cb, co, retp, retp);
	}

    private:
	void begin(DispatchObjCB cb, DispatchObj &co, C *&retp, const C *pref) {
	    caller = &co;
	    callercb = cb;
	    ret = &retp;
	    prefer = pref;
	    pool.lk.lock();
	    tryget();
	}

	DSP_DECLARE(Waiter, retry) {
	    pool.lk.lock();
	    queued = false;
	    tryget();
	}

	// pool lock held on entry and always released
	void tryget(void) {
	    typename Base::iterator it;

	    if (!(*ret = pool.acquire(prefer, it))) {
		queued = true;
		wait(retry, prefer ? *it->cv : pool.acv);
		return;
	    }
	    pool.lk.unlock();
	    caller->ready(callercb);
	}

	DispatchObj *caller = nullptr;
	DispatchObjCB callercb = nullptr;
	AsyncResourcePool &pool;
	const C *prefer = nullptr;
	bool queued = false;
	C **ret = nullptr;
    };

    explicit AsyncResourcePool(Dispatcher &d, uint lim = 32, uint maxcount = 1):
	Base(lim, maxcount), acv(d, this->lk) {}
    ~AsyncResourcePool() { this->clear(); }

private:
    using Base = ResourcePoolBase<C, AsyncResourcePool,
	unique_ptr<AsyncCondvar>>;

    void created(void) {
	if (acv)
	    acv.set(this->maxuse - 1);
    }
    void grown(uint n) {
	if (acv)
	    acv.set(n);
    }
    unique_ptr<AsyncCondvar> newcv(void) {
	return make_unique<AsyncCondvar>(acv.dispatcher(), this->lk);
    }
    void reaping(Base::Entry &e) { e.cv->requeue(acv); }
    void unblocked(void) {
	acv.broadcast();
	for (auto &e : this->pool)
	    e.cv->broadcast();
    }
    // pass one wakeup to a sticky waiter on it, else to any waiter
    void wake(Base::iterator it) {
	if (this->locked)
	    return;
	if (it != this->pool.end() && *it->cv)
	    it->cv->set();
	else if (acv)
	    acv.set();
    }

    AsyncCondvar acv;

    friend Base;
};

#endif // ResourcePool_h
