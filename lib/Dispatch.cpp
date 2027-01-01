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
#include <signal.h>
#include <time.h>
#include "Dispatch.h"

#ifdef DSP_WIN32_ASYNC
#pragma comment(lib, "user32.lib")

static constexpr const tchar *DispatchClass = T("DSP_CLASS");
uint Dispatcher::socketmsg;

#elif defined(DSP_EPOLL)

#include <sys/epoll.h>
#include <sys/eventfd.h>

using event_t = epoll_event;

#elif defined(DSP_KQUEUE)

#include <sys/event.h>
#include <sys/queue.h>
#ifndef NOTE_EOF
#define NOTE_EOF 0
#endif

using event_t = struct kevent;

static constexpr uint MIN_EVENTS = 32;
static const timespec zerots{};

#elif defined(__sun__)

#include <sys/devpoll.h>
#include <sys/queue.h>

using event_t = struct pollfd;

#endif

#define RETRY(call) while (UNLIKELY((int)(call) == -1) && interrupted(errno))

#if !defined(_WIN32) && !defined(DSP_POLL)
static constexpr uint MAX_EVENTS = 128;
#endif
static constexpr uint MAX_WAIT_TIME = 1 * 60 * 1000;
static constexpr uint MAX_IDLE_TIMER = 10 * 1000;
static constexpr uint MIN_IDLE_TIMER = 1 * 1000;
// bound thread creation on the poller even if every callback blocks
static constexpr uint STALL_BATCH = 3;
static constexpr uint STALL_TIME = 2;
static constexpr uint POLL_RETRY_TIME = 100;

static constexpr dspflag_t DSP_IO = DSP_Acceptable | DSP_Readable |
    DSP_Writeable | DSP_Closeable | DSP_PollFailed;
static constexpr dspflag_t DSP_ReadyAll = DSP_Ready | DSP_ReadyGroup;
static constexpr dspflag_t DSP_PostCB = DSP_Freed | DSP_Ready;
static constexpr dspflag_t DSP_SelectAll = DSP_Connecting | DSP_SelectAccept |
    DSP_SelectRead | DSP_SelectWrite | DSP_SelectClose;
#ifdef DSP_POLL
static constexpr dspflag_t DSP_PollRead = DSP_SelectAccept | DSP_SelectRead |
    DSP_SelectClose;
#endif

void Dispatcher::TimerSet::erase(DispatchTimer &dt) {
    if (dt.due() <= split)
	sorted.erase({dt.due(), &dt});
    unsorted.erase(&dt);
    // drop from an in-flight batch so it is not touched once freed
    for (uint u = 0; u < nfiring; u++) {
	DispatchTimer *p = &dt;

	if (firing[u].compare_exchange_strong(p, nullptr,
	    memory_order_acq_rel))
	    break;
    }
}

uint Dispatcher::TimerSet::get(msec_t when) {
    uint cnt = 0;
    auto it = sorted.begin();

    while (cnt < BATCHSZ && it != sorted.end() && it->first <= when) {
	DispatchTimer *dt = (it++)->second;

	dt->due(DispatchTimer::DSP_FIRING);
	firing[cnt++].store(dt, memory_order_relaxed);
    }
    nfiring = cnt;
    sorted.erase(sorted.begin(), it);
    return cnt;
}

DispatchTimer *Dispatcher::TimerSet::reorder(msec_t when) {
    for (DispatchTimer *dt : unsorted) {
	msec_t d = dt->due();

	if (d <= when && d > split)
	    sorted.emplace(d, dt);
    }
    split = when;
    return peek();
}

void Dispatcher::TimerSet::set(DispatchTimer &dt, msec_t when) {
    msec_t cur = dt.due();

    if (UNLIKELY(cur == when))
	return;
    if (UNLIKELY(cur <= split)) {
	if (when <= split) {
	    sorted_timerset::node_type node = sorted.extract({cur, &dt});

	    dt.due(when);
	    if (LIKELY(node)) {
		node.value().first = when;
		sorted.insert(std::move(node));
	    }
	    return;
	}
	sorted.erase({cur, &dt});
    }
    dt.due(when);
    if (when <= split)
	sorted.emplace(when, &dt);
}

Dispatcher::Dispatcher(const Config &config): cfg(config),
    due(DispatchTimer::DSP_NEVER_DUE)
#ifdef DSP_WIN32_ASYNC
    , interval(DispatchTimer::DSP_NEVER)
#endif
    {}

WARN_DISABLE(26430)
bool Dispatcher::exec() {
    bool counted = maxthreads != 0;
    bool running;

    olock.lock();
    running = !shutdown.load(memory_order_relaxed);
    while (LIKELY(running) && rlist) {
	dspflag_t flags;
	DispatchObj::Group *group;
	DispatchObj *obj = rlist.pop_front();
	bool follow = maxthreads > 1;

	lastpop = mticks();
	if (UNLIKELY(backlog))
	    --backlog;
	__builtin_prefetch(rlist.peek(), 0, 1);
	flags = obj->flags;
	if (UNLIKELY((group = obj->group) != nullptr)) {
	    __builtin_prefetch(group, 0, 3);
	    if (group->active) {
		if (!(flags & DSP_Freed))
		    obj->flags = (flags & ~DSP_Ready) | DSP_ReadyGroup;
		group->glist.push_back(*obj);
		continue;
	    }
	    group->active = true;
	} else if (UNLIKELY(flags & DSP_Freed)) {
	    reap(*obj);
	    running = !shutdown.load(memory_order_relaxed);
	    continue;
	}
	__builtin_prefetch((const void *)obj->dcb, 0, 3);
	for (;;) {
	    if (LIKELY(!(flags & DSP_Freed))) {
		const auto cb = obj->dcb;

		obj->flags = (flags & ~DSP_Ready) | DSP_Active;
		olock.unlock();
		if (counted) {
		    if (scanning.fetch_sub(1, memory_order_seq_cst) == 1 &&
			!rlist.empty())
			wake(1);
		    counted = false;
		}
		cb(obj);
		olock.lock();
		flags = obj->flags &= ~DSP_Active;
		group = obj->group;
		running = !shutdown.load(memory_order_relaxed);
	    }
	    if (UNLIKELY(flags & DSP_Freed)) {
		if (!group)
		    break;
		// delete while holding the group so no other member can run
		group->add();
		reap(*obj);
		running = running && !shutdown.load(memory_order_relaxed);
		flags = 0;
		if (group->refcount.release()) {
		    delete group;
		    group = nullptr;
		    break;
		}
	    }
	    // keep one follow-up local without starving unrelated ready work
	    if (UNLIKELY(!running) || (!follow && rlist))
		break;
	    follow = false;
	    if (!group || !group->glist) {
		if (flags & DSP_Ready)
		    continue;
		break;
	    }
	    if (flags & DSP_Ready) {
		obj->flags = (flags & ~DSP_Ready) | DSP_ReadyGroup;
		group->glist.push_back(*obj);
	    }
	    obj = group->glist.pop_front();
	    flags = obj->flags & ~DSP_ReadyGroup;
	}
	// a group parent has no DSP_Grouped flag but must still release group
	if (UNLIKELY(group || (flags & DSP_PostCB))) {
	    if (group) {
		group->active = false;
		if (UNLIKELY(group->glist)) {
		    DispatchObj *next;

		    if (flags & DSP_Ready) {
			flags = obj->flags = (flags & ~DSP_Ready) |
			    DSP_ReadyGroup;
			group->glist.push_back(*obj);
		    }
		    next = group->glist.pop_front();
		    if (!(next->flags & DSP_Freed))
			next->flags = (next->flags & ~DSP_ReadyGroup) |
			    DSP_Ready;
		    rlist.push_back(*next);
		}
	    }
	    if (flags & DSP_Freed) {
		reap(*obj);
		running = running && !shutdown.load(memory_order_relaxed);
	    } else if (flags & DSP_Ready) {
		rlist.push_back(*obj);
	    }
	}
    }
    olock.unlock();
    if (counted)
	scanning.fetch_sub(1, memory_order_seq_cst);
    return running;
}

int Dispatcher::run() {
    // producers skip wakeups while this thread counts as scanning or before
    // it is a registered waiter so recheck rlist once registered
    auto pending = [this] { return shutdown || !rlist.empty(); };

    Thread::current()->priority(-1);
    while (exec()) {
	dspsema4_t::WaitResult r;

	if (workers < Processor::count()) {
	    // libstdc++ semaphores spin before parking
#if defined(THREAD_PAUSE) && !defined(__GLIBCXX__)
	    if (scanning.load(memory_order_acquire) == 0)
		r = sema4.wait(INFINITE, 1024, pending);
	    else
		r = sema4.wait(MAX_WAIT_TIME, 0, pending);
#else
	    r = sema4.wait(INFINITE, 0, pending);
#endif
	} else if ((r = sema4.wait(MAX_WAIT_TIME, 0, pending)) ==
	    dspsema4_t::Timeout) {
	    break;
	}
	if (r != dspsema4_t::Released)
	    scanning.fetch_add(1, memory_order_relaxed);
    }
    workers--;
    return 0;
}

bool Dispatcher::worker(void) {
    Thread *t;
    uint_fast32_t w = workers.load(memory_order_relaxed);

    do {
	if (w >= maxthreads || shutdown.load(memory_order_relaxed))
	    return false;
    } while (!workers.compare_exchange_weak(w, w + 1, memory_order_relaxed));
    t = new Thread();
    if (UNLIKELY(!t->start(worker, this, stacksz, this))) {
	delete t;
	workers.fetch_sub(1, memory_order_relaxed);
	return false;
    }
    while ((t = wait(0)) != nullptr)
	delete t;
    return true;
}

// Linux socket writes raise SIGPIPE in the writing thread
void Dispatcher::nosigpipe(void) {
#ifndef _WIN32
    sigset_t sigs;

    sigemptyset(&sigs);
    sigaddset(&sigs, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &sigs, NULL);
#endif
}

int Dispatcher::worker(void *param) {
    nosigpipe();
    return ((Dispatcher *)param)->run();
}

#ifdef DSP_WIN32_ASYNC

int Dispatcher::onStart() {
    MSG msg;

    if (!socketmsg) {
	WNDCLASS wc;

	socketmsg = RegisterWindowMessage(T("Dispatch_Socket"));
	memset(&wc, 0, sizeof (wc));
	wc.lpfnWndProc = DefWindowProc;
	wc.cbWndExtra = 0;
	wc.hInstance = GetModuleHandle(NULL);
	wc.lpszClassName = DispatchClass;
	RegisterClass(&wc);
    }
    if ((wnd = CreateWindow(DispatchClass, T("Dispatch Window"), 0, 0, 0,
	CW_USEDEFAULT, CW_USEDEFAULT, 0, 0, GetModuleHandle(NULL), 0)) == NULL) {
	shutdown = true;
	return -1;
    }
    due = DispatchTimer::DSP_NEVER_DUE;
    scanning = 0;
    workers = 0;
    shutdown = false;
    for (;;) {
	if (!maxthreads)
	    exec();
	tlock.lock();
	polling.store(true, memory_order_relaxed);
	if (UNLIKELY(shutdown.load(memory_order_relaxed))) {
	    tlock.unlock();
	    break;
	}
	tlock.unlock();
	if (UNLIKELY(stalled.load(memory_order_relaxed)))
	    wakeup(unstall(mticks(), STALL_TIME));
	GetMessage(&msg, wnd, 0, 0);
	polling.store(false, memory_order_release);
	if (shutdown)
	    break;
	if (msg.message == socketmsg) {
	    DispatchSocket *ds;
	    uint evt = WSAGETSELECTEVENT(msg.lParam);

	    slock.lock();
	    ds = get_socket(msg.wParam);
	    slock.unlock();
	    if (ds) {
		olock.lock();
		if (ds->flags & DSP_Scheduled) {
		    // uint err = WSAGETSELECTERROR(msg.lParam);
		    if (evt & FD_READ)
			ds->msg = DispatchRead;
		    else if (evt & FD_ACCEPT)
			ds->msg = DispatchAccept;
		    if (evt & (FD_CONNECT | FD_WRITE)) {
			if (ds->msg == DispatchNone)
			    ds->msg = DispatchWrite;
			else
			    ds->flags |= DSP_Writeable;
		    }
		    if (evt & FD_CLOSE) {
			if (ds->msg == DispatchNone)
			    ds->msg = DispatchClose;
			else
			    ds->flags |= DSP_Closeable;
		    }
		    ds->flags &= ~DSP_Scheduled;
		    ready(*ds, ds->msg == DispatchAccept);
		} else {
		    if (evt & FD_READ)
			ds->flags |= DSP_Readable;
		    else if (evt & FD_ACCEPT)
			ds->flags |= DSP_Acceptable;
		    if (evt & (FD_CONNECT | FD_WRITE))
			ds->flags |= DSP_Writeable;
		    if (evt & FD_CLOSE)
			ds->flags |= DSP_Closeable;
		    olock.unlock();
		}
		removeTimer(*ds);
	    }
	} else if (msg.message == WM_TIMER) {
	    const DispatchTimer *dt;
	    msec_t now = mticks();

	    cache.store(now, memory_order_relaxed);
	    tlock.lock();
	    dt = handleTimers(now);
	    if (dt == nullptr && timers.half() < now + MIN_IDLE_TIMER)
		dt = timers.reorder(now + MAX_IDLE_TIMER);
	    if (dt == nullptr) {
		if (timers.empty()) {
		    due = DispatchTimer::DSP_NEVER_DUE;
		    interval = DispatchTimer::DSP_NEVER;
		    tlock.unlock();
		    KillTimer(wnd, DSP_TimerID);
		} else {
		    // unsorted timers only become due once reordered at split
		    due = timers.half();
		    interval = (ulong)(due - now);
		    tlock.unlock();
		    SetTimer(wnd, DSP_TimerID, interval, NULL);
		}
	    } else if (dt->due() < now + interval ||
		interval < MIN_IDLE_TIMER) {
		msec_t d = dt->due();

		due = d > now ? d : now;
		interval = (ulong)(due - now);
		tlock.unlock();
		SetTimer(wnd, DSP_TimerID, interval, NULL);
	    } else {
		due = now + interval;
		tlock.unlock();
	    }
	    cache.store(0, memory_order_relaxed);
	} else {
	    DefWindowProc(wnd, msg.message, msg.wParam, msg.lParam);
	    continue;
	}
    }
    polling.store(false, memory_order_release);
    KillTimer(wnd, DSP_TimerID);
    cleanup();
    DestroyWindow(wnd);
    wnd = 0;
    return 0;
}

#else

int Dispatcher::onStart() {
    msec_t now;

    nosigpipe();
#if defined(DSP_DEVPOLL) || defined(DSP_EPOLL) || defined(DSP_KQUEUE)
    closefds();
#endif
#if defined(DSP_POLL) || defined(DSP_DEVPOLL)
    Sockaddr addr(T("localhost")), raddr, waddr;
    Socket asock(SOCK_STREAM);
#ifdef DSP_POLL
    SocketSet irset, iwset, orset, owset, oeset;

    rset.clear();
    wset.clear();
#endif

    rsock.close();
    wsock.close();
    // a completed connect is queued so the blocking accepts cannot hang
    if (!asock.listen(addr) || !asock.sockname(addr) ||
	!wsock.connect(addr, 5000) || !wsock.sockname(waddr))
	return -1;
    // any local process can connect so accept only our own wsock
    do {
	if (!asock.accept(rsock) || !rsock.peername(raddr))
	    return -1;
    } while (!(raddr == waddr));
    asock.close();
    rsock.blocking(false);
#ifdef DSP_POLL
    rset.set(rsock);
#endif
    wsock.blocking(false);
#endif
#ifndef DSP_POLL
    event_t evts[MAX_EVENTS];
    int nevts = 0;

    ZERO(evts);
#endif
#ifdef DSP_DEVPOLL
    if ((evtfd = open("/dev/poll", O_RDWR)) == -1)
	return -1;
#elif defined(DSP_EPOLL)
    if ((evtfd = epoll_create1(EPOLL_CLOEXEC)) == -1)
	return -1;
#elif defined(DSP_KQUEUE)
    if ((evtfd = kqueue()) == -1)
	return -1;
    EV_SET(&evts[0], 1, EVFILT_USER, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 0,
	NULL);
    RETRY(kevent(evtfd, &evts[0], 1, NULL, 0, NULL));
#endif
#if defined(DSP_DEVPOLL) || defined(DSP_KQUEUE)
    fcntl(evtfd, F_SETFD, FD_CLOEXEC);
#endif
#ifdef DSP_DEVPOLL
    evts[0].fd = rsock.fd();
    evts[0].events = POLLIN;

    RETRY(pwrite(evtfd, &evts[0], sizeof (evts[0]), 0));
#elif defined(DSP_EPOLL)
    if ((wfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) == -1) {
	closefds();
	return -1;
    }
    evts[0].events = EPOLLIN;
    RETRY(nevts = epoll_ctl(evtfd, EPOLL_CTL_ADD, wfd, evts));
    if (UNLIKELY(nevts == -1)) {
	closefds();
	return -1;
    }
#endif
    cache.store(now = mticks(), memory_order_relaxed);
    due = DispatchTimer::DSP_NEVER_DUE;
    scanning = 0;
    workers = 0;
    shutdown = false;
    for (;;) {
	const DispatchTimer *dt;
	uint msec;

	tlock.lock();
	dt = handleTimers(now);
	polling.store(true, memory_order_relaxed);
	if (dt == nullptr && timers.half() < now + MIN_IDLE_TIMER)
	    dt = timers.reorder(now + MAX_IDLE_TIMER);
	if (dt == nullptr) {
	    if (timers.empty()) {
		msec = SOCK_INFINITE;
		due = DispatchTimer::DSP_NEVER_DUE;
	    } else {
		// unsorted timers only become due once reordered at split
		due = timers.half();
		msec = (uint)(due - now);
	    }
	} else {
	    msec_t d = dt->due();

	    msec = d > now ? (uint)(d - now) : 0;
	    due = now + msec;
	}
	if (UNLIKELY(!maxthreads)) {
	    tlock.unlock();
	    exec();
	    tlock.lock();
	    polling.store(true, memory_order_relaxed);
	}
	if (UNLIKELY(shutdown.load(memory_order_relaxed))) {
	    tlock.unlock();
	    break;
	}
#ifdef DSP_EPOLL
	if (UNLIKELY(zpending.load(memory_order_relaxed)))
	    msec = 0;
#endif
	tlock.unlock();
	if (UNLIKELY(stalled.load(memory_order_relaxed)))
	    msec = unstall(now, msec);
	cache.store(0, memory_order_relaxed);
#ifdef DSP_POLL
	slock.lock();
	irset = rset;
	iwset = wset;
	slock.unlock();
	if (!SocketSet::iopoll(irset, orset, iwset, owset, oeset, msec)) {
	    // Windows fills the error set before select() fails
	    orset.clear();
	    owset.clear();
	    oeset.clear();
	}
	polling.store(false, memory_order_release);
	cache.store(now = mticks(), memory_order_relaxed);
	handlePoll(orset, owset, oeset);
#elif defined(DSP_DEVPOLL)
	dvpoll dvp = {evts, MAX_EVENTS, (int)msec};

	nevts = ioctl(evtfd, DP_POLL, &dvp);
#elif defined(DSP_EPOLL)
	nevts = epoll_wait(evtfd, evts, MAX_EVENTS, (int)msec);
#elif defined(DSP_KQUEUE)
	if (UNLIKELY(msec == SOCK_INFINITE)) {
	    nevts = kevent(evtfd, NULL, 0, evts, MAX_EVENTS, NULL);
	} else {
	    timespec ts = {
		(long)(msec / 1000), (long)((msec % 1000) * 1000000)
	    };

#ifdef __APPLE__
	    // with no I/O, check for blocked callbacks before the 2 ms tick.
	    const bool probe = msec && maxthreads > 2 &&
		stalled.load(memory_order_relaxed) > 1 &&
		!slow.load(memory_order_relaxed);

	    if (probe)
		ts = {0, 100000};
#endif
	    nevts = kevent(evtfd, NULL, 0, evts, MAX_EVENTS, &ts);
#ifdef __APPLE__
	    if (probe && !nevts)
		stalled.store(1, memory_order_relaxed);
#endif
	}
#endif
#ifndef DSP_POLL
	polling.store(false, memory_order_release);
	cache.store(now = mticks(), memory_order_relaxed);
	if (LIKELY(nevts > 0))
	    handleEvents(evts, (uint)nevts);
#endif
#ifdef DSP_EPOLL
	if (UNLIKELY(zpending.load(memory_order_relaxed)))
	    reclaim();
#endif
    }
    polling.store(false, memory_order_release);
    cleanup();
    return 0;
}

#endif

void Dispatcher::cleanup(void) {
    for (;;) {
	Thread *t;

	sema4.broadcast();
	if ((t = wait()) == nullptr)
	    break;
	delete t;
    }
    // owners free their objects so only free erased and detached ones
    timers.clear();
    for (;;) {
	while (zlist)
	    rlist.push_back(*zlist.pop_front());
	if (rlist) {
	    DispatchObj *obj = rlist.pop_front();

	    while (obj->group && obj->group->glist)
		rlist.push_back(*obj->group->glist.pop_front());
	    obj->flags &= ~(DSP_Ready | DSP_ReadyGroup);
	    if (obj->flags & DSP_Freed)
		delete obj;
	} else if (owned.empty()) {
	    break;
	} else {
	    DispatchObj *obj = *owned.begin();

	    owned.erase(owned.begin());
	    obj->erase();
	}
    }
    backlog = 0;
#ifdef __APPLE__
    slow.store(false, memory_order_relaxed);
#endif
    stalled.store(0, memory_order_relaxed);
    zpending.store(false, memory_order_relaxed);
}

#if defined(DSP_DEVPOLL) || defined(DSP_EPOLL) || defined(DSP_KQUEUE)
void Dispatcher::closefds(void) {
#ifdef DSP_EPOLL
    if (wfd != -1) {
	close(wfd);
	wfd = -1;
    }
#endif
    if (evtfd != -1) {
	close(evtfd);
	evtfd = -1;
    }
}
#endif

// enter and leave locked
void Dispatcher::reap(DispatchObj &obj) {
    if (obj.flags & DSP_Polled) {
	zlist.push_back(obj);
	tlock.lock();
	zpending.store(true, memory_order_relaxed);
	tlock.unlock();
	wakeup(0);
    } else {
	olock.unlock();
	delete &obj;
	olock.lock();
    }
}

// free sockets queued while handling an event batch
void Dispatcher::reclaim(void) {
    uint cnt = 0;

    olock.lock();
    zpending.store(false, memory_order_relaxed);
    // workers delete them so the poller does not stall on close()
    while (zlist) {
	DispatchObj *obj = zlist.pop_front();

	obj->flags &= ~DSP_Polled;
	rlist.push_back(*obj);
	cnt++;
    }
    olock.unlock();
    if (cnt)
	wake(cnt);
}

#if defined(DSP_DEVPOLL) || defined(DSP_EPOLL) || defined(DSP_KQUEUE)

#ifdef DSP_DEVPOLL
#define DSP_EVENT_ERR(evt)	evt->revents & (POLLERR | POLLHUP)
#define DSP_EVENT_READ(evt)	evt->revents & POLLIN
#define DSP_EVENT_WRITE(evt)	evt->revents & POLLOUT
#define DSP_ONESHOT(ds, flag)	ds->flags &= ~(flag);
#elif defined(DSP_EPOLL)
#define DSP_EVENT_ERR(evt)	evt->events & (EPOLLERR | EPOLLHUP)
#define DSP_EVENT_READ(evt)	evt->events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)
#define DSP_EVENT_WRITE(evt)	evt->events & EPOLLOUT
#define DSP_EVENT_HUP(evt)	evt->events & (EPOLLRDHUP | EPOLLHUP | EPOLLERR)
#define DSP_ONESHOT(ds, flag)	ds->flags &= ~(flag);
#elif defined(DSP_KQUEUE)
#define DSP_EVENT_ERR(evt)	evt->flags & (EV_EOF | EV_ERROR)
#define DSP_EVENT_READ(evt)	evt->filter == EVFILT_READ && evt->data > 0
#define DSP_EVENT_WRITE(evt)	evt->filter == EVFILT_WRITE && evt->data > 0
#define DSP_ONESHOT(ds, flag)	ds->flags &= ~DSP_Scheduled;
#endif

void Dispatcher::handleEvents(const void *evts, uint nevts) {
    static constexpr uint EVT_READ = 0x01;
    static constexpr uint EVT_WRITE = 0x02;
    static constexpr uint EVT_ERR = 0x04;
#ifdef DSP_EPOLL
    static constexpr uint EVT_HUP = 0x08;
#endif
    DispatchSocket *batch[MAX_EVENTS];
    uint masks[MAX_EVENTS];
    uint rcnt = 0;
    bool rset = false;

    // phase 1: identify sockets from events
    for (uint u = 0; u < nevts; u++) {
	DispatchSocket *ds;
	const event_t *evt = (const event_t *)evts + u;
	uint mask = LIKELY(DSP_EVENT_READ(evt)) ? EVT_READ : 0;

#ifdef DSP_DEVPOLL
	if (UNLIKELY(evt->fd == rsock)) {
	    ds = nullptr;
	} else {
	    slock.lock();
	    ds = get_socket(evt->fd);
	    slock.unlock();
	    if (UNLIKELY(!ds)) {
		batch[u] = nullptr;
		masks[u] = 0;
		continue;
	    }
	}
#elif defined(DSP_EPOLL)
	ds = (DispatchSocket *)evt->data.ptr;
#elif defined(DSP_KQUEUE)
	ds = (DispatchSocket *)evt->udata;
#endif
	if (UNLIKELY(DSP_EVENT_WRITE(evt)))
	    mask |= EVT_WRITE;
	if (UNLIKELY(DSP_EVENT_ERR(evt)))
	    mask |= EVT_ERR;
#ifdef DSP_EPOLL
	if (UNLIKELY(DSP_EVENT_HUP(evt)))
	    mask |= EVT_HUP;
#endif
	if (LIKELY(ds)) {
	    __builtin_prefetch(ds, 1, 3);
	} else if (!rset) {
	    reset();
	    rset = true;
	}
	batch[u] = ds;
	masks[u] = mask;
    }
    // phase 2: keep timers so re-polls within slack skip tlock
    olock.lock();
    for (uint u = 0; u < nevts; u++) {
	DispatchSocket *ds = batch[u];
	dspflag_t flags;
	uint mask;

	if (UNLIKELY(!ds))
	    continue;
	mask = masks[u];
	flags = ds->flags;
	ds->flags &= ~DSP_Armed;
#ifdef DSP_EPOLL
	// a close is reported once so the next poll must re-arm to see it
	// even if the read that follows drains the socket
	if (UNLIKELY(mask & EVT_HUP))
	    ds->evmask = 0;
#endif
	if (UNLIKELY(flags & DSP_Freed)) {
	    continue;
#ifdef DSP_EPOLL
	// registration persists so only dispatch events a poll waits for
	} else if (LIKELY((flags & DSP_Scheduled) && (((mask & EVT_READ) &&
	    (flags & (DSP_SelectRead | DSP_SelectAccept))) || ((mask &
	    EVT_WRITE) && (flags & DSP_SelectWrite)) || ((mask & EVT_ERR) &&
	    (flags & DSP_SelectAll))))) {
#else
	} else if (LIKELY(flags & DSP_Scheduled)) {
#endif
	    DispatchMsg msg = ds->msg;

#ifdef DSP_EPOLL
	    if (UNLIKELY((mask & EVT_READ) && !(flags & (DSP_SelectRead |
		DSP_SelectAccept)))) {
		ds->flags |= DSP_Readable;
		mask &= ~EVT_READ;
	    }
	    if (UNLIKELY((mask & EVT_WRITE) && !(flags & DSP_SelectWrite))) {
		ds->flags |= DSP_Writeable;
		mask &= ~EVT_WRITE;
	    }
#endif
	    if (LIKELY(mask & EVT_READ))
		msg = UNLIKELY(flags & DSP_SelectAccept) ? DispatchAccept :
		    DispatchRead;
	    if (UNLIKELY(mask & EVT_WRITE)) {
		if (flags & DSP_Connecting)
		    msg = DispatchConnect;
		else if (msg == DispatchNone)
		    msg = DispatchWrite;
		else
		    ds->flags |= DSP_Writeable;
	    }
	    if (UNLIKELY(mask & EVT_ERR)) {
		if (msg == DispatchNone)
		    msg = DispatchClose;
		else
		    ds->flags |= DSP_Closeable;
	    }
	    ds->msg = msg;
	    DSP_ONESHOT(ds, DSP_SelectAll | DSP_Scheduled);
	    if (enqueue(*ds, msg == DispatchAccept))
		rcnt++;
	} else {
	    if (LIKELY(mask & EVT_READ))
		ds->flags |= DSP_Readable;
	    if (UNLIKELY(mask & EVT_WRITE))
		ds->flags |= DSP_Writeable;
	    if (UNLIKELY(mask & EVT_ERR))
		ds->flags |= DSP_Closeable;
#ifndef DSP_EPOLL
	    DSP_ONESHOT(ds, DSP_SelectAll);
#endif
	}
    }
    olock.unlock();
    if (LIKELY(rcnt))
	wake(rcnt);
}

#endif

#ifdef DSP_POLL

void Dispatcher::handlePoll(const SocketSet &rs, const SocketSet &ws,
    const SocketSet &es) {
    bool drain = false;
    uint rcnt = 0;

    auto consume = [&](const SocketSet &fds, dspflag_t interest,
	DispatchMsg msg) {
	for (uint u = 0; u < fds.size(); u++) {
	    socket_t fd = fds[u];
	    DispatchSocket *ds;
	    dspflag_t flags;

	    if (UNLIKELY(fd == rsock)) {
		drain = true;
		continue;
	    }
	    if (UNLIKELY((ds = get_socket(fd)) == nullptr))
		continue;
	    flags = ds->flags;
	    if (!(flags & interest))
		continue;
	    if (flags & DSP_PollRead)
		rset.unset(fd);
	    if (flags & DSP_SelectWrite)
		wset.unset(fd);
	    ds->flags &= ~(DSP_SelectAll | DSP_Armed);
	    if (!(flags & DSP_Scheduled))
		continue;
	    ds->msg = msg;
	    if (msg == DispatchRead && (flags & DSP_SelectAccept))
		ds->msg = DispatchAccept;
	    else if (msg == DispatchWrite && (flags & DSP_Connecting))
		ds->msg = DispatchConnect;
	    if (enqueue(*ds, ds->msg == DispatchAccept))
		rcnt++;
	}
    };

    slock.lock();
    olock.lock();
    consume(rs, DSP_PollRead, DispatchRead);
    consume(es, DSP_SelectAll, DispatchClose);
    consume(ws, DSP_SelectWrite, DispatchWrite);
    olock.unlock();
    slock.unlock();
    if (drain)
	reset();
    if (LIKELY(rcnt))
	wake(rcnt);
}

#endif

DispatchTimer *Dispatcher::handleTimers(msec_t now) {
    uint cnt;

    while ((cnt = timers.get(now)) > 0) {
	uint rcnt = 0;

	tlock.unlock();
	// claimed timers cannot be freed while olock is held
	olock.lock();
	for (uint u = 0; u < cnt; u++) {
	    DispatchTimer *dt;
	    msec_t firing = DispatchTimer::DSP_FIRING;

	    if (UNLIKELY((dt = timers.claim(u)) == nullptr))
		continue;
	    // skip a stale expiry re-armed, removed or raced by an event
	    if (UNLIKELY(!dt->tm.compare_exchange_strong(firing,
		DispatchTimer::DSP_NEVER_DUE, memory_order_relaxed) ||
		!(dt->flags & DSP_Scheduled)))
		continue;
	    if (!(dt->flags & DSP_ReadyAll)) {
		dt->msg = UNLIKELY(dt->flags & DSP_PollFailed) ? DispatchClose :
		    DispatchTimeout;
		dt->flags &= ~DSP_PollFailed;
	    }
	    if (enqueue(*dt, false))
		rcnt++;
	}
	olock.unlock();
	if (rcnt)
	    wake(rcnt);
	tlock.lock();
    }
    return timers.peek();
}

#ifndef DSP_WIN32_ASYNC
void Dispatcher::reset(void) const {
#if defined(DSP_POLL) || defined(DSP_DEVPOLL)
    char buf[16];

    RETRY(rsock.read(buf, sizeof (buf)));
#elif defined(DSP_EPOLL)
    eventfd_t buf;

    RETRY(eventfd_read(wfd, &buf));
#endif
}
#endif

bool Dispatcher::start(uint mthreads, uint stack) {
    maxthreads = mthreads;
    stacksz = stack ? stack : 128 * 1024;
    if (ThreadGroup::start(mthreads ? 64 * 1024 : stacksz)) {
	while (shutdown && getMainThread().getState() == Running)
	    msleep(1);
    }
    return !shutdown;
}

void Dispatcher::onStop() {
    const Thread *self = Thread::current();

    tlock.lock();
    if (!shutdown.exchange(true))
	wakeup(0);
    tlock.unlock();
    if (!self || self->getThreadGroup() != this) {
	while (!waitForMain(0)) {
	    wakeup(0);
	    msleep(1);
	}
#if defined(DSP_DEVPOLL) || defined(DSP_EPOLL) || defined(DSP_KQUEUE)
	closefds(); // after the last wakeup() from this thread
#endif
    }
}

void Dispatcher::wakeup(ulong msec) {
#ifdef DSP_WIN32_ASYNC
    interval = msec;
    do {
	SetTimer(wnd, DSP_TimerID, msec, NULL);
    } while (interval > msec);
#else
    (void)msec;
    if (!polling.load(memory_order_relaxed) ||
	!polling.exchange(false, memory_order_acquire))
	return;
#if defined(DSP_POLL) || defined(DSP_DEVPOLL)
    wsock.write("", 1);
#elif defined(DSP_EPOLL)
    RETRY(eventfd_write(wfd, 1));
#elif defined(DSP_KQUEUE)
    event_t evt;

    if (msec)
	EV_SET(&evt, 0, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, msec, NULL);
    else
	EV_SET(&evt, 1, EVFILT_USER, EV_ENABLE, NOTE_TRIGGER, 0, NULL);
    RETRY(kevent(evtfd, &evt, 1, NULL, 0, &zerots));
#endif
#endif
}

void Dispatcher::addTimer(DispatchTimer &dt) {
    tlock.lock();
    timers.insert(dt);
    tlock.unlock();
}

void Dispatcher::cancelTimer(DispatchTimer &dt, bool del) {
    if (del)
	eraseTimer(dt);
    else
	removeTimer(dt);
    cancelReady(dt, del);
}

void Dispatcher::eraseTimer(DispatchTimer &dt) {
    tlock.lock();
    timers.erase(dt);
    tlock.unlock();
}

void Dispatcher::removeTimer(DispatchTimer &dt) {
    if (dt.due() == DispatchTimer::DSP_NEVER_DUE)
	return;
    tlock.lock();
    timers.set(dt, DispatchTimer::DSP_NEVER_DUE);
    tlock.unlock();
}

void Dispatcher::setTimer(DispatchTimer &dt, DispatchObj::DispatchObjCB cb,
    ulong msec) {
    if (LIKELY(msec)) {
	msec_t now, tmt;

	if (msec == DispatchTimer::DSP_NEVER) {
	    now = 0;
	    tmt = DispatchTimer::DSP_NEVER_DUE;
	} else {
	    now = ticks();
	    tmt = now + msec;
	}
	// flag first so an expiry racing the set below is not dropped
	olock.lock();
	dt.callback(cb);
	dt.flags |= DSP_Scheduled;
	olock.unlock();
	if (UNLIKELY(schedule(dt, tmt)))
	    wakeup((ulong)(tmt - now));
    } else {
	removeTimer(dt);
	olock.lock();
	dt.callback(cb);
	ready(dt);
    }
}

void Dispatcher::cancelSocket(DispatchSocket &ds, bool del) {
    socket_t fd = ds.fd();

#if defined(DSP_EPOLL) || defined(DSP_POLL)
    // unregister before a delete is queued so no new events reference ds
    unmapSocket(ds, fd);
    cancelTimer(ds, del);
#else
    cancelTimer(ds, false);
    if (!ds.mapped || fd == SOCK_INVALID) {
	if (del)
	    cancelTimer(ds, true);
	return;
    }
#ifdef DSP_WIN32_ASYNC
    slock.lock();
    smap.erase(fd);
    slock.unlock();
    olock.lock();
    ds.mapped = false;
    if (ds.flags & DSP_SelectAll) {
	ds.flags &= ~DSP_SelectAll;
	olock.unlock();
	WSAAsyncSelect(fd, wnd, socketmsg, 0);
    } else {
	olock.unlock();
    }
#else
    olock.lock();
    ds.mapped = false;
    if (ds.flags & DSP_SelectAll) {
#ifdef DSP_DEVPOLL
	ds.flags &= ~DSP_SelectAll;
	olock.unlock();

	event_t evt = {fd, POLLREMOVE, 0};

	slock.lock();
	smap.erase(fd);
	slock.unlock();
	RETRY(pwrite(evtfd, &evt, sizeof (evt), 0));
#elif defined(DSP_KQUEUE)
	event_t chgs[2], evts[MIN_EVENTS];
	uint nevts = 0;

	if (ds.flags & (DSP_SelectRead | DSP_SelectAccept))
	    EV_SET(&chgs[nevts++], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
	if (ds.flags & DSP_SelectWrite)
	    EV_SET(&chgs[nevts++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
	ds.flags &= ~DSP_SelectAll;
	olock.unlock();
	int n;

	RETRY(n = kevent(evtfd, chgs, (int)nevts, evts, MIN_EVENTS, &zerots));
	if (n > 0)
	    handleEvents(evts, (uint)n);
#endif
    } else {
	olock.unlock();
    }
#endif
    if (del)
	cancelTimer(ds, true);
#endif
}

void Dispatcher::unmapSocket(DispatchSocket &ds, socket_t fd) {
    bool mapped;

#ifdef DSP_POLL
    slock.lock();
#endif
    olock.lock();
    mapped = ds.mapped;
    ds.mapped = ds.rdrain = false;
    ds.flags &= ~(DSP_SelectAll | DSP_IO | DSP_Armed);
    olock.unlock();
#ifdef DSP_EPOLL
    if (mapped && fd != SOCK_INVALID)
	RETRY(epoll_ctl(evtfd, EPOLL_CTL_DEL, fd, 0));
#elif defined(DSP_POLL)
    if (mapped && fd != SOCK_INVALID) {
	smap.erase(fd);
	rset.unset(fd);
	wset.unset(fd);
    }
    slock.unlock();
#else
    (void)mapped;
    (void)fd;
#endif
}

void Dispatcher::pollSocket(DispatchSocket &ds, DispatchObj::DispatchObjCB cb,
    ulong timeout, DispatchMsg m) {
    bool b;
#ifdef DSP_POLL
    bool newinterest = false;
#endif
    dspflag_t flags;
    msec_t now = 0;
    msec_t tmt = 0;
    static constexpr dspflag_t ioarray[] = {
	DSP_Readable | DSP_Closeable, DSP_Writeable | DSP_Closeable,
	DSP_Readable | DSP_Writeable | DSP_Closeable, DSP_Acceptable |
	DSP_Readable, DSP_Writeable | DSP_Closeable, DSP_Closeable, 0, 0
    };
    static constexpr dspflag_t sarray[] = {
	DSP_SelectRead, DSP_SelectWrite, DSP_SelectRead | DSP_SelectWrite,
	DSP_SelectAccept, DSP_Connecting | DSP_SelectWrite, DSP_SelectClose, 0,
	0
    };
#ifdef DSP_WIN32_ASYNC
    static constexpr long sockevts[] = {
	FD_READ | FD_CLOSE, FD_WRITE | FD_CLOSE, FD_READ | FD_WRITE | FD_CLOSE,
	FD_ACCEPT, FD_CONNECT | FD_WRITE | FD_CLOSE, FD_CLOSE, 0, 0
    };
#elif defined(DSP_DEVPOLL)
    static constexpr long sockevts[] = {
	POLLIN, POLLOUT, POLLIN | POLLOUT, POLLIN, POLLOUT, 0, 0, 0
    };
#elif defined(DSP_EPOLL)
    uint32_t events;
    static constexpr uint sockevts[] = {
	EPOLLIN | EPOLLPRI | EPOLLRDHUP, EPOLLOUT,
	EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLOUT, EPOLLIN, EPOLLOUT, 0, 0, 0
    };
#endif
#if defined(DSP_EPOLL) || defined(DSP_KQUEUE)
    bool drained = ds.rdrain;
#endif
    // drained() callers skip reads until a poll clears it
    ds.rdrain = false;
#ifdef DSP_POLL
    slock.lock();
#elif !defined(DSP_EPOLL)
    if (UNLIKELY(!ds.mapped)) {
	ds.mapped = true;
#if defined(DSP_WIN32_ASYNC) || defined(DSP_DEVPOLL)
	slock.lock();
	smap[ds.fd()] = &ds;
	slock.unlock();
#endif
    }
#endif
    olock.lock();
    ds.callback(cb);
    flags = ds.flags;
    if (UNLIKELY(flags & (DSP_ReadyAll | DSP_Freed))) {
	olock.unlock();
#ifdef DSP_POLL
	slock.unlock();
#endif
	return;
    }
    if (flags & ioarray[m]) {
	if ((flags & DSP_Writeable) &&
	    (m == DispatchWrite || m == DispatchReadWrite || m ==
	    DispatchConnect)) {
	    ds.flags &= ~(DSP_Writeable | DSP_Scheduled);
	    ds.msg = m == DispatchConnect ? DispatchConnect : DispatchWrite;
	} else if (LIKELY((flags & DSP_Readable) && (m == DispatchRead || m ==
	    DispatchReadWrite))) {
	    ds.flags &= ~(DSP_Readable | DSP_Scheduled);
	    ds.msg = DispatchRead;
	// an accept edge that arrived while not polling is recorded as readable
	} else if ((flags & DSP_Acceptable) || (m == DispatchAccept &&
	    (flags & DSP_Readable))) {
	    ds.flags &= ~(DSP_Acceptable | DSP_Readable | DSP_Scheduled);
	    ds.msg = DispatchAccept;
	} else if (flags & DSP_Closeable) {
	    ds.flags &= ~(DSP_Closeable | DSP_Scheduled);
	    ds.msg = DispatchClose;
	}
#ifdef DSP_POLL
	slock.unlock();
#endif
	ready(ds, m == DispatchAccept);
	return;
    }
    b = sarray[m] == (flags & DSP_SelectAll);
#if defined(DSP_EPOLL) || defined(DSP_KQUEUE)
    // no event has consumed the edge armed by the previous poll
    if (flags & DSP_Armed)
	drained = true;
#endif
#ifdef DSP_KQUEUE
    // EV_CLEAR edges only fire on new data so re-adding re-checks unread data
    if (b && !drained && (m == DispatchRead || m == DispatchReadWrite ||
	m == DispatchClose))
	b = false;
#endif
    ds.flags &= ~(DSP_SelectAll | DSP_IO);
    ds.flags |= sarray[m] | DSP_Scheduled | DSP_Armed;
#ifdef DSP_EPOLL
    events = sockevts[m] | EPOLLERR | EPOLLHUP | EPOLLET;
    // connection() drains accepts and MOD rejects EPOLLEXCLUSIVE
    if (UNLIKELY(m == DispatchAccept))
	b = true;
    b = ds.mapped && (b || (events == ds.evmask && drained));
#endif
    ds.msg = DispatchNone;
#ifdef DSP_POLL
    if (!b) {
	const socket_t fd = ds.fd();
	const bool wasr = flags & DSP_PollRead;
	const bool wasw = flags & DSP_SelectWrite;
	const bool isr = sarray[m] & DSP_PollRead;
	const bool isw = sarray[m] & DSP_SelectWrite;

	if (UNLIKELY(!ds.mapped)) {
	    smap[fd] = &ds;
	    ds.mapped = true;
	}
	if (isr != wasr) {
	    if (isr)
		rset.set(fd);
	    else
		rset.unset(fd);
	}
	if (isw != wasw) {
	    if (isw)
		wset.set(fd);
	    else
		wset.unset(fd);
	}
	newinterest = (isr && !wasr) || (isw && !wasw);
    }
    slock.unlock();
#endif
#ifdef DSP_EPOLL
    // readiness can arrive before epoll_ctl() returns
    if (b)
	olock.unlock();
#elif !defined(DSP_POLL)
    olock.unlock();
#endif
    if (timeout == DispatchTimer::DSP_NEVER) {
	removeTimer(ds);
    } else {
	const msec_t cur = ds.due();
	const msec_t slack = timeout >> 6;

	now = ticks();
	tmt = now + timeout;
	if (LIKELY(cur != DispatchTimer::DSP_NEVER_DUE &&
	    cur + slack >= tmt && cur <= tmt + slack) || !schedule(ds, tmt))
	    tmt = 0;
    }
#ifdef DSP_POLL
    olock.unlock();
#endif
    if (b) {
	if (tmt)
	    wakeup((ulong)(tmt - now));
	return;
    }
#ifdef DSP_WIN32_ASYNC
    if (UNLIKELY(WSAAsyncSelect(ds.fd(), wnd, socketmsg, sockevts[(int)m]))) {
	removeTimer(ds);
	olock.lock();
	ds.flags &= ~DSP_Scheduled;
	ds.msg = DispatchClose;
	ready(ds);
    }
#else
#ifdef DSP_POLL
    if (newinterest) {
	wakeup(0);
	return;
    }
#elif defined(DSP_DEVPOLL)
    event_t evt = {ds.fd(), sockevts[m] | POLLERR | POLLHUP, 0};

    RETRY(pwrite(evtfd, &evt, sizeof (evt), 0));
#elif defined(DSP_EPOLL)
    int op = ds.mapped ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
    event_t evt;
    int ret;

    evt.data.ptr = &ds;
    evt.events = events;
    if (UNLIKELY(m == DispatchAccept))
	evt.events |= EPOLLEXCLUSIVE;
    RETRY(ret = epoll_ctl(evtfd, op, ds.fd(), &evt));
    if (UNLIKELY(ret == -1 && op == EPOLL_CTL_MOD && errno == ENOENT)) {
	op = EPOLL_CTL_ADD;
	RETRY(ret = epoll_ctl(evtfd, op, ds.fd(), &evt));
    }
    if (LIKELY(ret == 0)) {
	ds.mapped = true;
	ds.evmask = events;
	ds.flags |= DSP_Polled;
	olock.unlock();
    } else {
	const bool transient = errno == ENOMEM || errno == ENOSPC;

	if (op == EPOLL_CTL_ADD)
	    ds.mapped = false;
	ds.evmask = 0;
	ds.flags &= ~(DSP_SelectAll | DSP_Armed);
	if (transient) {
	    olock.unlock();
	    retry(ds);
	} else {
	    removeTimer(ds);
	    ds.msg = DispatchClose;
	    ready(ds);
	}
    }
#elif defined(DSP_KQUEUE)
    event_t chgs[6], evts[MIN_EVENTS];
    uint nevts = 0;

    if (LIKELY(m == DispatchRead || m == DispatchReadWrite || m ==
	DispatchAccept || m == DispatchClose)) {
	EV_SET(&chgs[nevts++], ds.fd(), EVFILT_READ,
	    EV_ADD | EV_CLEAR | EV_ENABLE, NOTE_EOF, 0, &ds);
	if ((flags & DSP_SelectWrite) && m != DispatchReadWrite)
	    EV_SET(&chgs[nevts++], ds.fd(), EVFILT_WRITE, EV_DISABLE, 0, 0,
		&ds);
    }
    if (UNLIKELY(m == DispatchWrite || m == DispatchReadWrite || m ==
	DispatchConnect)) {
	EV_SET(&chgs[nevts++], ds.fd(), EVFILT_WRITE,
	    EV_ADD | EV_CLEAR | EV_ENABLE, NOTE_EOF, 0, &ds);
	if ((flags & DSP_SelectRead) && m != DispatchReadWrite)
	    EV_SET(&chgs[nevts++], ds.fd(), EVFILT_READ, EV_DISABLE, 0, 0, &ds);
    }
    if (tmt) {
	EV_SET(&chgs[nevts++], 0, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0,
	    (ulong)(tmt - now), NULL);
	tmt = 0;
    }
    bool nomem = false;
    int n;

    RETRY(n = kevent(evtfd, chgs, (int)nevts, evts, MIN_EVENTS, &zerots));
    if (UNLIKELY(n < 0))
	nomem = errno == ENOMEM;
    nevts = 0;
    for (int i = 0; i < n; ++i) {
	if (UNLIKELY((evts[i].flags & EV_ERROR) && evts[i].data == ENOMEM &&
	    (DispatchSocket *)evts[i].udata == &ds))
	    nomem = true;
	else
	    evts[nevts++] = evts[i];
    }
    if (nevts)
	handleEvents(evts, nevts);
    if (UNLIKELY(nomem))
	retry(ds);
#endif
    if (tmt)
	wakeup((ulong)(tmt - now));
#endif
}

// Close after a pause so callers that poll again cannot spin
void Dispatcher::retry(DispatchSocket &ds) {
    olock.lock();
    ds.flags &= ~(DSP_SelectAll | DSP_Armed);
    ds.flags |= DSP_PollFailed;
    olock.unlock();
    if (schedule(ds, ticks() + POLL_RETRY_TIME))
	wakeup(POLL_RETRY_TIME);
}

// true if tmt is the new earliest due time that the poller must wake for
bool Dispatcher::schedule(DispatchTimer &dt, msec_t tmt) {
    bool earlier;

    tlock.lock();
    timers.set(dt, tmt);
    earlier = tmt < due;
    if (earlier)
	due = tmt;
    tlock.unlock();
    return earlier;
}

void Dispatcher::addReady(DispatchObj &obj, DispatchObj::DispatchObjCB cb,
    bool hipri, DispatchMsg reason) {
    olock.lock();
    obj.callback(cb);
    if (!(obj.flags & DSP_ReadyAll))
	obj.msg = reason;
    ready(obj, hipri);
}

void Dispatcher::adopt(DispatchObj &obj) {
    olock.lock();
    obj.flags |= DSP_Detached;
    olock.unlock();
    alock.lock();
    owned.insert(&obj);
    alock.unlock();
}

DispatchObj::DispatchObj(child_t, DispatchObj &parent, DispatchObjCB cb):
    dcb(cb), dspr(parent.dspr), flags(DSP_Grouped) {
    Group *g = parent.group ? nullptr : new Group();

    dspr.olock.lock();
    if (!parent.group) {
	g->active = (parent.flags & DSP_Active) != 0;
	parent.group = g;
	g = nullptr;
    }
    group = &parent.group->add();
    dspr.olock.unlock();
    delete g;
}

DispatchObj::~DispatchObj() {
    DispatchObj::cancel();
    if (flags & DSP_Detached)
	dspr.disown(*this);
    if (group && group->refcount.release())
	delete group;
}

void Dispatcher::cancelReady(DispatchObj &obj, bool del) {
    bool queued = false;

    olock.lock();
    obj.flags &= ~DSP_Scheduled;
    if (obj.flags & DSP_ReadyAll)
	removeReady(obj);
    if (del && !(obj.flags & DSP_Freed)) {
	obj.flags |= DSP_Freed;
	if (!(obj.flags & DSP_Active)) {
	    rlist.push_front(obj);
	    queued = true;
	}
    }
    olock.unlock();
    if (queued)
	wake();
}

void Dispatcher::disown(DispatchObj &obj) {
    alock.lock();
    owned.erase(&obj);
    alock.unlock();
}

void Dispatcher::removeReady(DispatchObj &obj) {
    if (obj.flags & DSP_Ready) {
	obj.flags &= ~DSP_Ready;
	if (!(obj.flags & DSP_Active))
	    rlist.pop(obj);
    } else if (obj.flags & DSP_ReadyGroup) {
	obj.flags &= ~DSP_ReadyGroup;
	// NOLINTNEXTLINE(clang-analyzer-core.CallAndMessage)
	obj.group->glist.pop(obj);
    }
}

// enter and leave locked, true if obj was added to rlist
bool Dispatcher::enqueue(DispatchObj &obj, bool hipri) {
    dspflag_t flags = obj.flags &= ~DSP_Scheduled;

    if (UNLIKELY(flags & (DSP_ReadyAll | DSP_Freed))) {
	// already queued
    } else if (UNLIKELY(flags & DSP_Active)) {
	obj.flags = flags | DSP_Ready;
    } else if (UNLIKELY((flags & DSP_Grouped) && obj.group->active)) {
	obj.flags = flags | DSP_ReadyGroup;
	if (UNLIKELY(hipri))
	    obj.group->glist.push_front(obj);
	else
	    obj.group->glist.push_back(obj);
    } else {
	obj.flags = flags | DSP_Ready;
	if (UNLIKELY(hipri))
	    rlist.push_front(obj);
	else
	    rlist.push_back(obj);
	return true;
    }
    return false;
}

// enter locked, leave unlocked for performance
void Dispatcher::ready(DispatchObj &obj, bool hipri) {
    const bool queued = enqueue(obj, hipri);
    // don't wait for the poller to confirm an already idle queue
    const bool idle = queued && rlist.size() == 1 &&
	mticks() >= lastpop + STALL_TIME;

    olock.unlock();
    if (queued)
	wake(1, idle);
}

void Dispatcher::call(DispatchObj &obj, dspcb_t cb) {
    DispatchObj::Group *group;
    bool queued = false;

    olock.lock();
    // a child constructed concurrently can create the group
    group = obj.group;
    obj.dcb = cb;
    if (!(obj.flags & DSP_ReadyAll))
	obj.msg = DispatchNone;
    if (UNLIKELY(shutdown.load(memory_order_relaxed)) || (obj.flags &
	(DSP_Active | DSP_ReadyAll | DSP_Freed)) || (group && group->active)) {
	ready(obj);
	return;
    }
    if (group)
	group->active = true;
    obj.flags |= DSP_Active;
    olock.unlock();
    cb(&obj);
    olock.lock();
    obj.flags &= ~DSP_Active;
    // exec() reaps or reruns obj and the group's next member
    if ((group = obj.group) != nullptr) {
	group->active = false;
	if (group->glist) {
	    DispatchObj *next = group->glist.pop_front();

	    if (!(next->flags & DSP_Freed))
		next->flags = (next->flags & ~DSP_ReadyGroup) | DSP_Ready;
	    rlist.push_back(*next);
	    queued = true;
	}
    }
    if (obj.flags & (DSP_Ready | DSP_Freed)) {
	rlist.push_back(obj);
	queued = true;
    }
    olock.unlock();
    if (queued)
	wake();
}

uint Dispatcher::unstall(msec_t now, uint msec) {
    const msec_t st = stalled.load(memory_order_relaxed);
    uint pending, n;

    if (!st)
	return msec;
    if (now < st + STALL_TIME)
	return (min)(msec, (uint)(st + STALL_TIME - now));
    olock.lock();
    pending = rlist.size();
    // add one for a slow queue; ramp up only if the stall persists
    if (now >= lastpop + STALL_TIME)
	n = st == 1 ? 1 : min(pending, STALL_BATCH);
    else
	n = backlog != 0;
#ifdef __APPLE__
    // each pop counts down the previous sample, not new arrivals.
    slow.store(pending && backlog, memory_order_relaxed);
#endif
    backlog = pending;
    stalled.store(pending ? now : 0, memory_order_relaxed);
    olock.unlock();
    if (!pending)
	return msec;
    if (n)
	wake(n, true);
    return (min)(msec, STALL_TIME);
}

// start or signal workers for cnt newly ready objects, called unlocked
void Dispatcher::wake(uint cnt, bool force) {
    uint maxwake = (cnt + 1) / 2;
    uint rsz;
    uint_fast32_t s;

    if (UNLIKELY(!maxthreads)) {
	if (polling.load(memory_order_relaxed))
	    wakeup(0);
	return;
    }
    // rlist size is stored relaxed under olock so order it before reading
    // scanning, pairing with workers that leave scanning then check rlist
#ifdef __SANITIZE_THREAD__
    // tsan does not model fences so order through scanning instead
    s = scanning.fetch_add(0, memory_order_seq_cst);
#else
    atomic_thread_fence(memory_order_seq_cst);
    s = scanning.load(memory_order_relaxed);
#endif
    rsz = rlist.size();
    while (cnt && rsz > s) {
	uint n = (min)({cnt, maxwake, (uint)(rsz - s)});
	// leave room for the poller without serializing dual-core callbacks
	static const uint cpus = Processor::count();
	const uint cap =
#ifdef __APPLE__
	    !slow.load(memory_order_relaxed) ? min(2U, cpus) :
#endif
	    cpus > 2 ? cpus - 1 : cpus;
	const uint w = (uint)workers.load(memory_order_relaxed);
	const uint parked = sema4.waiting();
	const uint awake = w > parked ? w - parked : 0;

	if (!force && awake >= cap) {
	    msec_t z = 0;

	    if (!stalled.load(memory_order_relaxed) &&
		stalled.compare_exchange_strong(z, 1, memory_order_relaxed)) {
		// pair with polling under tlock before poller checks stalled
		const FastSpinLocker lkr(tlock);

		wakeup(0);
	    }
	    return;
	}
	if (!force)
	    n = (min)(n, cap - awake);

	if (scanning.compare_exchange_weak(s, s + n, memory_order_acquire,
	    memory_order_relaxed)) {
	    uint unwoken = sema4.release(n);
	    uint done = n - unwoken;

	    if (UNLIKELY(unwoken)) {
		if (unwoken == n && worker()) {
		    scanning.fetch_sub(unwoken - 1, memory_order_relaxed);
		    done = 1;
		} else {
		    scanning.fetch_sub(unwoken, memory_order_relaxed);
		}
	    }
	    if (!done || done == cnt)
		break;
	    cnt -= done;
	}
	rsz = rlist.size();
	s = scanning.load(memory_order_seq_cst);
    }
}

int DispatchIOSocket::handshake(DispatchObjCB cb, ulong msec) {
    const long ret = Socket::handshake();

    if (ret)
	return ret > 0 ? 1 : -1;
    // the layer flips this to a read poll when it waits for the peer
    poll(cb, msec, DispatchWrite);
    return 0;
}

// report buffered input or poll for the event the layer is blocked on
bool DispatchSocket::layerpoll(DispatchObjCB cb, DispatchMsg &reason) {
    const uint st = layer()->state();
    const bool rd = reason == DispatchRead || reason == DispatchReadWrite;
    const bool wr = reason == DispatchWrite || reason == DispatchReadWrite;

    if (rd && (st & SocketLayer::Pending)) {
	ready(cb, false, DispatchRead);
	return true;
    }
    if (rd || wr) {
	const bool r = (rd && !(st & SocketLayer::ReadWrites)) ||
	    (wr && (st & SocketLayer::WriteReads));
	const bool w = (wr && !(st & SocketLayer::WriteReads)) ||
	    (rd && (st & SocketLayer::ReadWrites));

	reason = r && w ? DispatchReadWrite : r ? DispatchRead : DispatchWrite;
    }
    return false;
}

void DispatchClientSocket::connect(const Sockaddr &sa, ulong msec, DispatchObjCB
    cb) {
    if (!cb)
	cb = connected;
    if (mapped)
	(void)close();
    if (!open(sa.family()) || !blocking(false))
	ready(cb, false, DispatchClose);
    else if (Socket::connect(sa))
	ready(cb, false, DispatchConnect);
    else if (!blocked())
	ready(cb, false, DispatchClose);
    else
	poll(cb, msec, DispatchConnect);
}

void DispatchClientSocket::connected() {
    onConnect();
}

bool DispatchListenSocket::listen(const Sockaddr &sa, bool reuse, int queue,
    DispatchObjCB cb, bool start) {
    if (!cb)
	cb = connection;
    addr = sa;
    if (!Socket::listen(addr, reuse, queue))
	return false;
    blocking(false);
    if (start)
	poll(cb, DispatchTimer::DSP_NEVER, DispatchAccept);
    else
	callback(cb);
    return true;
}

void DispatchListenSocket::connection() {
    Socket s;

    if (error())
	return;
    while (accept(s, true, true)) { // NOSONAR
#ifndef __linux__
	s.movehigh();
#endif
	onAccept(s);
// edge triggered: a skipped re-arm only fires again for new connections
#if defined(DSP_EPOLL) || defined(DSP_KQUEUE)
	s = SOCK_INVALID;
#else
	break;
#endif
    }
    relisten();
}
