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

#ifndef HTTPServer_h
#define HTTPServer_h

#include <map>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>
#include <version>
#ifdef __cpp_lib_flat_map
#include <flat_map>
#endif
#include "Dispatch.h"
#include "Prometheus.h"
#include "Service.h"

class Timing;

class BLISTER HTTPServerSocket: public DispatchServerSocket {
public:
    // literal attribute names are hashed at compile time
    using attrkey = basic_strkey<char, true>;
    using attrmap = unordered_map<const char *, const char *, strihash,
	strieq>;
#ifdef __cpp_lib_flat_map
    // a handful of headers: sorted vectors beat hashing, inserts are O(n)
    using hdrmap = flat_map<const char *, const char *, striless>;
#else
    using hdrmap = attrmap;
#endif

    HTTPServerSocket(Dispatcher &d, const Socket &sock);
    virtual ~HTTPServerSocket();

    const attrmap &arguments(void) const { return args; }
    const hdrmap &attributes(void) const { return attrs; }
    const attrmap &postarguments(void) const { return postargs; }
    static bool urldecode(char *buf, attrmap &amap);
    virtual string_view mimetype(const char *ext) const;
    void start(void) override { readable(readhdrs, rto); }
    static void pause(bool b) { paused = b; }
    static void senddate(bool b) { date = b; }
    static const tchar *section(void) { return T("http"); }

protected:
    string argdata;
    bool connclose = false;
    iovec iov[3] = {};
    bufferstream<char> hdrs, ss;
    const char *path = nullptr, *prot = nullptr;
    char *postdata = nullptr;
    ulong postsz = 0;

    const char *arg(const attrkey &name) const { return find(args, name); }
    const char *attr(const attrkey &name) const { return find(attrs, name); }
    const char *postarg(const attrkey &name) const {
	return find(postargs, name);
    }
    template<class C> bufferstream<char> &operator <<(const C &c) {
	return ss << c;
    }
    void header(string_view attr, string_view val);
    using DispatchObj::error;
    void error(uint sts, bool close = false);
    void error(uint sts, const char *errstr, bool close = false);
    void reply(const char *data, ulong len);
    // takes fd: streamed from it as the socket drains
    void reply(int fd, ulong sz);
    void reply(string_view sv = {}) { reply(sv.data(), (ulong)sv.size()); }
    void reply(uint sts) { status(sts, {}); reply(); }
    void sendmetrics(bool close = false);
    // empty mime omits Content-Type; empty str uses statusmsg()
    void status(uint sts, string_view mime = "text/plain", time_t mtime = 0,
	string_view str = {}, bool close = false);
    virtual void del(void) { error(501); }
    virtual void disconnect(DispatchObjCB cb = done) { ready(cb); }
    virtual void exec(void);
    virtual void get(bool head = false);
    // overrides call the base first
    virtual void metrics(PrometheusWriter &w) const;
    virtual void post(void) { error(501); }
    // call at beginning of PUT or POST unless all body data read
    virtual void postpre(DispatchObjCB cb) { ready(cb); }
    // subclass owned postdata must be nulled in its dtor to avoid this delete
    virtual void postdata_free(void) { delete [] postdata; }
    virtual void postdata_grow(DispatchObjCB cb, ulong keepsize, ulong newsize);
    virtual void put(void) { error(501); }
    // reply() is done with its data; cb defers if pipelined or body still used
    virtual void replydone(DispatchObjCB cb) {
	if (datasz || postdatasz)
	    ready(cb);
	else
	    cb(this);
    }
    DSP_DECLARE(HTTPServerSocket, done);
    DSP_DECLARE(HTTPServerSocket, send);

private:
    enum class Method: uchar { Other, Delete, Get, Head, Post, Put };

    attrmap args, postargs;
    hdrmap attrs;
    ulong chunkin = 0;
    uint chunktrailers = 0;		// 1 + trailer lines after the last chunk
    bool postchunking = false;
    const char *cmd = nullptr;
    bool connkeepalive = false;
    char *data = nullptr;
    ulong datasz = 0, sz = 0;
    unique_ptr<char[]> fbuf;
    int ffd = -1;
    ulong fleft = 0;
#ifdef __linux__
    off_t foff = 0;
#endif
    usec_t hstart = 0;
    bool ka = false, nagleon = true, staticfile = false;
    Method method = Method::Other;
    ulong postdatasz = 0, postin = 0;
    uint rto = 30 * 1000, wto = 150 * 1000;
    char savechar = 0;
    uint _status = 0;
    usec_t begin = 0;
    static bool date;
    static atomic_bool paused;

    void fileclose(void);
#ifdef __linux__
    bool filedirect(void) const;
#endif
    int filenext(void);
    template<class M>
    const char *find(const M &amap, const attrkey &name) const {
	auto it = amap.find(name);

	return it == amap.end() ? nullptr : it->second;
    }
    static const char *httpdate(time_t t, char (&buf)[30]);
    static bool readfull(int fd, char *buf, size_t len);
    static string_view resource(string_view p);
    void scan(char *buf, ulong len, bool append = false);
    template<class F> static bool splitargs(char *buf, const F &f);
    static string_view statusmsg(uint sts);
    DSP_DECLARE(HTTPServerSocket, parse);
    DSP_DECLARE(HTTPServerSocket, readhdrs);
    DSP_DECLARE(HTTPServerSocket, readpost);
    DSP_DECLARE(HTTPServerSocket, senddone);
};

#endif // HTTPServer_h
