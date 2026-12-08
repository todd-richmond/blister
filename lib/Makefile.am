include $(top_srcdir)/build/Makefile.inc

EXTRA_DIST = Version.rc Windows.cpp

include_HEADERS = ClientPool.h Config.h Dispatch.h HTTPClient.h \
	HTTPServer.h Log.h LRUCache.h MPHTTPServer.h Prometheus.h stdapi.h \
	Resolver.h Service.h SMTPClient.h ResourcePool.h Socket.h Streams.h \
	Thread.h Timing.h TLSSocket.h

lib_LTLIBRARIES = libblister.la libblistertls.la

libblister_la_SOURCES = Config.cpp Dispatch.cpp \
	HTTPClient.cpp HTTPServer.cpp Log.cpp Prometheus.cpp Resolver.cpp \
	Service.cpp SMTPClient.cpp Socket.cpp Thread.cpp Timing.cpp Unix.c

libblister_la_CPPFLAGS = $(AM_CPPFLAGS) -DBUILD_BLISTER $(IDN2_CPPFLAGS)
libblister_la_LDFLAGS = $(AM_LDFLAGS) $(SHARED_LDFLAGS) -avoid-version
libblister_la_LIBADD = $(IDN2_LIBS)

libblistertls_la_SOURCES = MPHTTPServer.cpp TLSSocket.cpp
libblistertls_la_CPPFLAGS = $(AM_CPPFLAGS) -DBUILD_BLISTERTLS $(TLS_CPPFLAGS)
libblistertls_la_LDFLAGS = $(AM_LDFLAGS) $(SHARED_LDFLAGS) -avoid-version
libblistertls_la_LIBADD = libblister.la $(TLS_LIBS)
