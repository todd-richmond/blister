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

#ifndef stdapi_h
#define stdapi_h

// defines, typedefs and code to make non-UNIX systems support POSIX APIs

#if defined(__GNUC__) || defined(__clang__)
#define CONSTANT_P(x)		__builtin_constant_p(x)
#define LIKELY(c)		__builtin_expect(!!(c), 1)
#define UNLIKELY(c)		__builtin_expect(!!(c), 0)
#else
#define CONSTANT_P(x)		false
#define LIKELY(c)		(c)
#define UNLIKELY(c)		(c)
#endif

#ifdef _MSC_VER
#define _CRT_NONSTDC_NO_DEPRECATE
#define _CRT_SECURE_NO_WARNINGS
#define __builtin_prefetch(p, i, j)
#define __no_sanitize(check)
#define __noinline		__declspec(noinline)
#define __no_sanitize_address
#define __no_sanitize_memory
#define __no_sanitize_thread
#define DLL_EXPORT		__declspec(dllexport)
#define DLL_IMPORT		__declspec(dllimport)
#define DLL_LOCAL
#define PRAGMA_STR(s)		__pragma(s)
#define WARN_DISABLE(w)		PRAGMA_STR(warning(disable: w))
#define WARN_ENABLE(w)		PRAGMA_STR(warning(default: w))
#define WARN_POP()		PRAGMA_STR(warning(pop))
#define WARN_PUSH()		PRAGMA_STR(warning(push))
#elif defined(__GNUC__)
#ifdef __OPTIMIZE__
#define __forceinline		inline __attribute__((always_inline))
#else
#define __forceinline		inline
#endif
#define __no_sanitize(check)	__attribute__((no_sanitize(check)))
#define __noinline		__attribute__((noinline))
#define __no_sanitize_address	__no_sanitize("address")
#define __no_sanitize_memory	__no_sanitize("memory")
#define __no_sanitize_thread	__no_sanitize("thread")
#define DLL_EXPORT		__attribute__((visibility("default")))
#define DLL_IMPORT		__attribute__((visibility("default")))
#define DLL_LOCAL		__attribute__((visibility("hidden")))
#define PRAGMA_STR(s)		_Pragma (#s)
#ifdef __clang__
#define WARN_DISABLE(w)		PRAGMA_STR(GCC diagnostic ignored \
    "-Wunknown-warning-option") \
				PRAGMA_STR(GCC diagnostic ignored #w)
#else
#define WARN_DISABLE(w)		PRAGMA_STR(GCC diagnostic ignored #w)
#endif
#define WARN_ENABLE(w)		PRAGMA_STR(GCC diagnostic warning #w)
#define WARN_POP()		PRAGMA_STR(GCC diagnostic pop)
#define WARN_PUSH()		PRAGMA_STR(GCC diagnostic push)
#endif

#define WARN_PUSH_DISABLE(w)	WARN_PUSH() \
				WARN_DISABLE(w)

#ifdef __cplusplus
#define EXTERNC			extern "C" {
#define EXTERNC_		}
#else
#define EXTERNC
#define EXTERNC_
#endif

#ifdef _WIN32
#ifndef BLISTER_DLL
#define BLISTER
#define BLISTERTLS
#elif !defined(_DLL)
#error blister DLL needs the DLL CRT so errno and the heap are shared
#endif
#endif
#ifndef BLISTER
#ifdef BUILD_BLISTER
#define BLISTER			DLL_EXPORT
#else
#define BLISTER			DLL_IMPORT
#endif
#ifdef BUILD_BLISTERTLS
#define BLISTERTLS		DLL_EXPORT
#else
#define BLISTERTLS		DLL_IMPORT
#endif
#endif

// Windows callers instantiate header-only templates for their own types.
#ifdef _WIN32
#define BLISTER_TEMPLATE
#else
#define BLISTER_TEMPLATE	BLISTER
#endif

#ifdef _WIN32
#ifdef _DEBUG
#pragma inline_depth(0)	// with /Ob1: only __forceinline expands
#endif
#pragma warning(disable: 4018 4068 4081 4097 4100 4103 4127 4146 4200 4201 4250)
#pragma warning(disable: 4251 4335 4324 4503 4511 4512 4530 4577 4619 4625 4626)
#pragma warning(disable: 4668 4702 4710 4711 4786 4820 4996 5026 5027 26110)
#pragma warning(disable: 26135 26400 26401 26402 26408 26409 26426 26429 26432)
#pragma warning(disable: 26433 26434 26438 26440 26443 26445 26446 26447 26455)
#pragma warning(disable: 26457 26462 26472 26475 26494 26496 26497 28125 26477)
#pragma warning(disable: 26481 26482 26485 26486 26487 26489 26492 26493 26812)
#pragma warning(disable: 26814 26466 26818 26819 26821 26826)

#ifndef WIN32
#define WIN32
#endif
#define _WIN32_WINNT		_WIN32_WINNT_WIN10
#define NTDDI_VERSION		NTDDI_WIN10_CO	// Windows 11
#define NOIME
#define NOMCX
#define NOSERVICE
#define WIN32_LEAN_AND_MEAN

#define fstat			__fstat
#define ino_t			__ino_t
#define rename			_rename
#define stat			__sstat
#define statvfs			__statvfs
#define wstatvfs		__wstatvfs
#define _INO_T_DEFINED
#define _STAT_DEFINED
#define _STATVFS_DEFINED
#define _WSTAT_DEFINED
#define _WSTATVFS_DEFINED

#if _MSC_VER >= 1900
typedef __int64 _ino_t;	// -V677
#endif
#define __STDC__		1
#include <ctype.h>
#include <direct.h>
#include <io.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#undef __STDC__
#ifdef _CRT_INTERNAL_NONSTDC_NAMES
#undef _CRT_INTERNAL_NONSTDC_NAMES
#define _CRT_INTERNAL_NONSTDC_NAMES	1
#endif
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <WinSock2.h>
#include <ws2def.h>
#pragma comment(lib, "ws2_32.lib")
#include <sys/stat.h>

#undef _INO_T_DEFINED
#undef _STAT_DEFINED
#undef _WSTAT_DEFINED
#undef fstat
#undef ino_t
#undef rename
#undef stat
#undef wstat
#define stricmp			_stricmp
#define wcsicmp			_wcsicmp

#ifndef __cplusplus
#define inline			__inline
#endif

#define O_COMPRESSED		0x010000
#define O_POSIX			0x020000
#define O_SYNC			0x040000
#define O_DIRECT		0x080000
#define O_OVERLAPPED		0x100000
#define O_BACKUP		0x200000
#define O_NONBLOCK		0x400000
#define O_CLOEXEC		0x0080	// _O_NOINHERIT
#define O_DSYNC			O_SYNC
#define O_SHORT_LIVED		_O_SHORT_LIVED
#define O_TMPFILE		O_TEMPORARY

#define SIGALRM			14	// POSIX value; exit status only
#define SIGHUP			SIGBREAK
#define SIGKILL			9	// POSIX value
#define SIGCHLD			80	// out of range
#define SIGPIPE			81

#define S_IRUSR			_S_IREAD
#define S_IWUSR			_S_IWRITE
#define S_IXUSR			_S_IEXEC
#define S_IRWXU			(S_IRUSR | S_IWUSR | S_IXUSR)
#define S_IRGRP			00040
#define S_IWGRP			00020
#define S_IXGRP			00010
#define S_IRWXG			(S_IRGRP | S_IWGRP | S_IXGRP)
#define S_IROTH			00004
#define S_IWOTH			00002
#define S_IXOTH			00001
#define S_IRWXO			(S_IROTH | S_IWOTH | S_IXOTH)

#define F_OK			0
#define X_OK			(1 << 0)
#define W_OK			(1 << 1)
#define R_OK			(1 << 2)

#define F_ULOCK			0
#define F_LOCK			1
#define F_TLOCK			2
#define F_TEST			3

#define F_RDLCK			0
#define F_WRLCK			1
#define F_UNLCK			2
#define F_DUPFD			0
#define F_GETFD			1
#define F_SETFD			2
#define F_GETFL			3
#define F_SETFL			4
#define F_GETLK			5
#define F_SETLK			6
#define F_SETLKW		7

#define FD_CLOEXEC		1

#define STDIN_FILENO		0
#define STDOUT_FILENO		1
#define STDERR_FILENO		2

#define S_IFLNK			0xA000
#define S_ISDIR(m)		(((m) & S_IFMT) == S_IFDIR)
#define S_ISLNK(m)		(((m) & S_IFMT) == S_IFLNK)
#define S_ISREG(m)		(((m) & S_IFMT) == S_IFREG)

#define CLOCK_REALTIME			0
#define CLOCK_MONOTONIC			1
#define CLOCK_PROCESS_CPUTIME_ID	2
#define CLOCK_THREAD_CPUTIME_ID		3
#define CLOCK_BOOTTIME			CLOCK_MONOTONIC
#define CLOCK_MONOTONIC_COARSE		CLOCK_MONOTONIC
#define CLOCK_MONOTONIC_RAW		CLOCK_MONOTONIC
#define CLOCK_REALTIME_COARSE		CLOCK_REALTIME

#define _SC_CLK_TCK		2
#define _SC_OPEN_MAX		4
#define _SC_PAGESIZE		30
#define _SC_PAGE_SIZE		_SC_PAGESIZE
#define _SC_NPROCESSORS_CONF	83
#define _SC_NPROCESSORS_ONLN	84

#define LOCK_SH			1
#define LOCK_EX			2
#define LOCK_NB			4
#define LOCK_UN			8

#define PATH_MAX		MAX_PATH

#define bcopy(a, b, c)		memmove(b, a, c)
#define bzero(a, b)		memset(a, 0, b)
#define chown(p, o, g)		0
#define fchown(f, o, g)		0
#define lchown(p, o, g)		0
#define getcwd			_getcwd
#define getuid()		0
#define getgid()		0
#define geteuid			getuid
#define getegid			getgid
#define getpid			_getpid
#define kill(pid, sig)		sigsend(P_PID, pid, sig)
#define	popen			_popen
#define	pclose			_pclose
#define setuid(uid)		0
#define setgid(gid)		0
#define seteuid			setuid
#define setegid			setgid
#define sleep(x)		Sleep((x) * 1000)
#define strcasecmp		stricmp
#define strncasecmp		strnicmp
#define waitpid(pid, sts, opt)	cwait(sts, pid, opt)
#define wcserror		_wcserror
#define	wexecvp			_wexecvp
#define wgetcwd			_wgetcwd
#define wgetenv			_wgetenv
#define wtof			_wtof
#define wtoi			_wtoi
#define wtol			_wtol

typedef __int64 llong;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef unsigned __int64 ullong;
typedef wchar_t wchar;

typedef int clockid_t;
typedef ushort gid_t;
typedef int id_t;
typedef llong ino_t;	// -V677
typedef short nlink_t;
typedef long pid_t;
typedef long timer_t;
typedef ushort uid_t;
typedef ushort mode_t;
typedef uint useconds_t;
#if !defined(_SSIZE_T_) && !defined(_SSIZE_T_DEFINED)
typedef intptr_t ssize_t;		// matches libuv
#define SSIZE_MAX		INTPTR_MAX
#define _SSIZE_T_
#define _SSIZE_T_DEFINED
#endif

typedef enum idtype {
    P_PID, P_PPID, P_PGID, P_SID, P_CID, P_UID, P_GID, P_ALL
} idtype_t;

// UNIX directory emulation
typedef struct dirent {
    char *d_ino;
    long d_off;
    char *d_name;
} dirent;

typedef struct wdirent {
    wchar *d_ino;
    long d_off;
    wchar *d_name;
} wdirent;

typedef struct WDIR WDIR;

// UTF-8 names over the wide API
typedef struct DIR {
    WDIR *wdir;
    dirent dir;
    char name[MAX_PATH * 3];
} DIR;

struct WDIR {
    void *hdl;
    wdirent dir;
    WIN32_FIND_DATAW wfd;
    wchar path[1];
};

#define telldir(p)		(p->dir.d_off)
#define rewinddir(dirp)		seekdir(dirp, 0L)
#define wrewinddir(dirp)	wseekdir(dirp, 0L)

// stat routines that support inodes and devices properly
struct stat {
    ino_t st_ino;
    ulong st_dev;
    ulong st_rdev;
    size_t st_size;
    ulong st_atime;
    ulong st_mtime;
    ulong st_ctime;
    nlink_t st_nlink;
    ushort st_mode;
    ushort st_uid;
    ushort st_gid;
};

// statvfs emulation
#define FSTYPSZ			16

typedef struct statvfs {
    ulong f_bsize;			// preferred file system block size
    ulong f_frsize;			// fundamental file system block size
    ulong f_blocks;			// total # of blocks of f_frsize
    ulong f_bfree;			// total # of free blocks of f_frsize
    ulong f_bavail;			// # of free blocks for non-superuser
    ulong f_files;			// total # of file nodes (inodes)
    ulong f_ffree;			// total # of free file nodes
    ulong f_favail;			// # of free nodes for non-superuser
    ulong f_fsid;			// file system id (dev for now)
    char f_basetype[FSTYPSZ];		// target fs type name
    ulong f_flag;			// bit-mask of flags
    ulong f_namemax;			// maximum file name length
} statvfs_t;

// writev emulation
typedef struct _WSABUF iovec;
typedef struct _WSABUF iovec_t;
typedef ULONG iovlen_t;
#define iov_len			len
#define iov_base		buf

struct timezone {
    int tz_minuteswest;
    int tz_dsttime;
};

struct flock {
    short l_type;
    short l_whence;
    llong l_start;
    llong l_len;
    pid_t l_pid;
};

// replacement CLib supports atomic rename, deleting open files and socket fds
#define fileno(stream)		((int)_get_osfhandle(_fileno(stream)))

EXTERNC
extern BLISTER int access(const char *path, int mode);
extern BLISTER int chmod(const char *path, int mode);
extern BLISTER int chsize(int fd, llong len);
extern BLISTER int clock_gettime(clockid_t id, struct timespec *ts);
extern BLISTER int close(int fd);
extern BLISTER void closedir(DIR *dir);
extern BLISTER int creat(const char *path, int mode);
extern BLISTER int copy_file(const char *from, const char *to, int check);
extern BLISTER int dup(int fd);
extern BLISTER int dup2(int from, int to);
extern BLISTER int eof(int fd);
extern BLISTER int fchmod(int fd, int mode);
extern BLISTER int fcntl(int fd, int cmd, ...);
extern BLISTER int fdatasync(int fd);
extern BLISTER llong filelength(int fd);
extern BLISTER int flock(int fd, int op);
extern BLISTER int fstat(int fd, struct stat *buf);
extern BLISTER int fsync(int fd);
extern BLISTER int ftruncate(int fd, llong len);
extern BLISTER int futimes(int fd, const struct timeval tv[2]);
extern BLISTER int getpagesize(void);
extern BLISTER int gettimeofday(struct timeval *tv, struct timezone *tz);
extern BLISTER int isatty(int fd);
extern BLISTER int link(const char *from, const char *to);
// Windows locks are mandatory: other handles can't access locked ranges
extern BLISTER int lockf(int fd, int op, llong len);
extern BLISTER llong lseek(int, llong, int);
extern BLISTER int lstat(const char *path, struct stat *buf);
extern BLISTER int mkdir(const char *path, int mode);
extern BLISTER char *mkdtemp(char *path);
extern BLISTER int mkstemp(char *path);
extern BLISTER char *mktemp(char *path);
extern BLISTER int nanosleep(const struct timespec *req, struct timespec *rem);
extern BLISTER int open(const char *path, int mode, ...);
extern BLISTER DIR *opendir(const char *path);
extern BLISTER int pipe(int fds[2]);
// Windows moves then restores the fd offset: racy with concurrent read/write
extern BLISTER ssize_t pread(int fd, void *buf, size_t len, llong off);
extern BLISTER ssize_t pwrite(int fd, const void *buf, size_t len, llong off);
extern BLISTER int read(int, void *, unsigned int);
extern BLISTER dirent *readdir(DIR *dir);
extern BLISTER ssize_t readlink(const char *path, char *buf, size_t sz);
extern BLISTER char *realpath(const char *path, char *resolved);
extern BLISTER ssize_t readv(int fd, iovec *vec, int numvec);
extern BLISTER int rename(const char *from, const char *to);
extern BLISTER int rmdir(const char *path);
extern BLISTER void seekdir(DIR *dir, long offset);
extern BLISTER int setmode(int fd, int mode);
extern BLISTER int sigsend(idtype_t idtype, id_t id, int sig);
extern BLISTER int stat(const char *path, struct stat *buf);
extern BLISTER int statvfs(const char *path, struct statvfs *buf);
extern BLISTER int symlink(const char *target, const char *path);
extern BLISTER long sysconf(int name);
extern BLISTER llong tell(int fd);
extern BLISTER int truncate(const char *path, llong len);
extern BLISTER int umask(int mode);
extern BLISTER int unlink(const char *path);
extern BLISTER int usleep(useconds_t usec);
extern BLISTER int utimes(const char *path, const struct timeval tv[2]);
extern BLISTER int waccess(const wchar *path, int mode);
extern BLISTER int wchmod(const wchar *path, int mode);
extern BLISTER void wclosedir(WDIR *dir);
extern BLISTER int wcopy_file(const wchar *from, const wchar *to, int check);
extern BLISTER int wcreat(const wchar *path, int mode);
extern BLISTER wchar *wmktemp(wchar *path);
extern BLISTER int wlink(const wchar *from, const wchar *to);
extern BLISTER int wlstat(const wchar *path, struct stat *buf);
extern BLISTER int wmkdir(const wchar *path, int mode);
extern BLISTER wchar *wmkdtemp(wchar *path);
extern BLISTER int wmkstemp(wchar *path);
extern BLISTER int wopen(const wchar *path, int mode, ...);
extern BLISTER WDIR *wopendir(const wchar *path);
extern BLISTER wdirent *wreaddir(WDIR *dir);
extern BLISTER ssize_t wreadlink(const wchar *path, wchar *buf, size_t sz);
extern BLISTER wchar *wrealpath(const wchar *path, wchar *resolved);
extern BLISTER int wrename(const wchar *from, const wchar *to);
extern BLISTER int wrmdir(const wchar *path);
extern BLISTER int write(int, const void *, uint);
extern BLISTER ssize_t writev(int fd, const iovec *vec, int numvec);
extern BLISTER void wseekdir(WDIR *dir, long);
extern BLISTER int wstat(const wchar *wpath, struct stat *buf);
extern BLISTER int wstatvfs(const wchar *wpath, struct statvfs *buf);
extern BLISTER int wsymlink(const wchar *target, const wchar *path);
extern BLISTER int wtruncate(const wchar *path, llong len);
extern BLISTER int wunlink(const wchar *path);
extern BLISTER int wutimes(const wchar *path, const struct timeval tv[2]);
EXTERNC_

#define asctime_r(tm, buf, sz)	asctime_s(buf, sz, tm)
#define ctime_r(clock, buf)	(ctime_s(buf, 26, clock), (buf))
#define gmtime_r(clock, buf)	(gmtime_s((buf), (clock)) ? nullptr : (buf))
#define localtime_r(clock, buf)	(localtime_s((buf), (clock)) ? nullptr : (buf))
#define strerror_r(e, buf, sz)	strerror_s(buf, sz, e)

#else // _WIN32

#define __BSD_VISIBLE		1
#define _DARWIN_C_SOURCE
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define MAC_OS_X_VERSION_MIN_REQUIRED	MAC_OS_X_VERSION_15_0

#include <ctype.h>
#include <unistd.h>
#include <limits.h>
#ifdef __AVX2__
#include <immintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <sys/time.h>
#include <sys/uio.h>

#define __cdecl
#define __declspec(x)
#ifndef __fastcall
#define __fastcall
#endif
#define __stdcall

#ifndef ENOSR
#define ENOSR			ENOBUFS
#endif

#ifndef O_BINARY
#define O_BINARY		0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC		0
#endif
#define O_COMPRESSED		0
#ifndef O_DIRECT
#define O_DIRECT		0
#endif
#define O_SEQUENTIAL		0
#define O_SHORT_LIVED		0
#ifndef O_TMPFILE
#define O_TMPFILE		0
#endif
#define O_TEMPORARY		O_TMPFILE

#define stricmp			strcasecmp
#define strnicmp		strncasecmp
#define wcsicmp			wcscasecmp
#define wcsnicmp		wcsncasecmp

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#ifdef __APPLE__
typedef long timer_t;
#endif
#define BSD_BASE
typedef unsigned short ushort;
typedef unsigned int uint;
#endif

typedef size_t iovlen_t;
typedef long long llong;
typedef unsigned long ulong;
typedef unsigned long long ullong;
typedef wchar_t wchar;

#ifdef CLOCK_MONOTONIC_FAST
#define CLOCK_BOOTTIME		CLOCK_UPTIME
#define CLOCK_BOOTTIME_COARSE	CLOCK_UPTIME_FAST
#ifndef CLOCK_MONOTONIC_COARSE
#define CLOCK_MONOTONIC_COARSE	CLOCK_MONOTONIC_FAST
#endif
#ifndef CLOCK_REALTIME_COARSE
#define CLOCK_REALTIME_COARSE	CLOCK_REALTIME_FAST
#endif
#elif !defined(CLOCK_BOOTTIME)
#ifdef CLOCK_MONOTONIC_RAW
#define CLOCK_BOOTTIME		CLOCK_MONOTONIC_RAW
#else
#define CLOCK_BOOTTIME		CLOCK_MONOTONIC
#endif
#endif
#ifndef CLOCK_MONOTONIC_COARSE
#define CLOCK_MONOTONIC_COARSE	CLOCK_MONOTONIC
#endif
#ifndef CLOCK_MONOTONIC_RAW
#define CLOCK_MONOTONIC_RAW	CLOCK_MONOTONIC
#endif
#ifndef CLOCK_REALTIME_COARSE
#define CLOCK_REALTIME_COARSE	CLOCK_REALTIME
#endif

#if (defined(BSD_BASE) || defined(__sun__)) && !defined(__APPLE__)
EXTERNC
extern int wcscasecmp(const wchar_t *, const wchar_t *);
EXTERNC_
#endif
#endif // _WIN32

#define ZERO(x)			memset(&(x), 0, sizeof (x))

#ifndef O_NOATIME
#define O_NOATIME		0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW		0
#endif

// 8 / 16 bit char string macros
#ifdef _UNICODE
#ifndef UNICODE
#define UNICODE
#endif

#define _T(str)			L##str
#define T(str)			_T(str)

#define tstring			wstring
#define tstring_view		wstring_view
#define tstrcmp			wcscmp
#define tstricmp		wcsicmp
#define tstrncmp		wcsncmp
#define tstrnicmp		wcsnicmp
#define tstrcat			wcscat
#define tstrncat		wcsncat
#define tstrcpy			wcscpy
#define tstrncpy		wcsncpy
#define tstrlen			wcslen
#define	tstrchr			wcschr
#define tstrrchr		wcsrchr
#define tstrspn			wcsspn
#define tstrcspn		wcscspn
#define tstrpbrk		wcspbrk
#define tstrstr			wcsstr
#define tstrtok			wcstok
#define tstrdup			wcsdup
#define tstrerror		wcserror
#define tstrerror_r(e, buf, sz)	_wcserror_s(buf, sz, e)
#define tstrftime		wcsftime
#define ttof			wtof
#define ttoi			wtoi
#define ttol			wtol
#define tstrtod			wcstod
#define tstrtol			wcstol
#define tstrtoll		wcstoll
#define tstrtoul		wcstoul
#define tstrtoull		wcstoull
#define tstrtoq			wcstoq
#define texecvp			wexecvp
#define tgetcwd			wgetcwd
#define tgetenv			wgetenv
#define istalnum		iswalnum
#define istalpha		iswalpha
#define istblank		iswblank
#define istcntrl		iswcntrl
#define istdigit		iswdigit
#define istgraph		iswgraph
#define istlower		iswlower
#define istprint		iswprint
#define istpunct		iswpunct
#define istspace		iswspace
#define istupper		iswupper
#define istxdigit		iswxdigit
#define totupper		towupper
#define totlower		towlower
#define tmain			wmain

#define tfprintf		fwprintf
#define tprintf			wprintf
#define tsnprintf		swprintf
#define tsprintf		swprintf
#define tvfprintf		vfwprintf
#define tvprintf		vwprintf
#define tvsprintf		vswprintf
#define tfscanf			fwscanf
#define tscanf			wscanf
#define tsscanf			swscanf

#define tdirent			wdirent
#define tDIR			WDIR

#define taccess			waccess
#define tchmod			wchmod
#define tclosedir		wclosedir
#define tlink			wlink
#define tlstat			wlstat
#define tmkdir			wmkdir
#define tmkdtemp		wmkdtemp
#define tmkstemp		wmkstemp
#define tmktemp			wmktemp
#define topendir		wopendir
#define treaddir		wreaddir
#define treadlink		wreadlink
#define trealpath		wrealpath
#define trename			wrename
#define trewinddir		wrewinddir
#define trmdir			wrmdir
#define tseekdir		wseekdir
#define tstat			wstat
#define tstatvfs		wstatvfs
#define tsymlink		wsymlink
#define ttruncate		wtruncate
#define tunlink			wunlink
#define tutimes			wutimes

#define tspawnl			_wspawnl
#define tspawnle		_wspawnle
#define tspawnlp		_wspawnlp
#define tspawnlpe		_wspawnlpe
#define tspawnv			_wspawnv
#define tspawnve		_wspawnve
#define tspawnvp		_wspawnvp
#define tspawnvpe		_wspawnvpe

typedef wchar tchar;
typedef wchar tuchar;

#else	// UNICODE
#define T(str)			str

#define tstring			string
#define tstring_view		string_view
#define tstrcmp			strcmp
#define tstricmp		stricmp
#define tstrncmp		strncmp
#define tstrnicmp		strnicmp
#define tstrcat			strcat
#define tstrncat		strncat
#define tstrcpy			strcpy
#define tstrncpy		strncpy
#define tstrlen			strlen
#define	tstrchr			strchr
#define tstrrchr		strrchr
#define tstrspn			strspn
#define tstrcspn		strcspn
#define tstrpbrk		strpbrk
#define tstrstr			strstr
#define tstrtok			strtok
#define tstrdup			strdup
#define tstrerror		strerror
#define tstrerror_r		strerror_r
#define tstrftime		strftime
#define ttof			atof
#define ttoi			atoi
#define ttol			atol
#define tstrtod			strtod
#define tstrtol			strtol
#define tstrtoll		strtoll
#define tstrtoul		strtoul
#define tstrtoull		strtoull
#define tstrtoq			strtoq
#define texecvp			execvp
#define tgetcwd			getcwd
#define tgetenv			getenv
#define istalnum(c)		isalnum((uchar)c)
#define istalpha(c)		isalpha((uchar)c)
#define istblank(c)		isblank((uchar)c)
#define istcntrl(c)		iscntrl((uchar)c)
#define istdigit(c)		isdigit((uchar)c)
#define istgraph(c)		isgraph((uchar)c)
#define istlower(c)		islower((uchar)c)
#define istprint(c)		isprint((uchar)c)
#define istpunct(c)		ispunct((uchar)c)
#define istspace(c)		isspace((uchar)c)
#define istupper(c)		isupper((uchar)c)
#define istxdigit(c)		isxdigit((uchar)c)
#define totupper(c)		toupper((uchar)c)
#define totlower(c)		tolower((uchar)c)
#define tmain			main

#define tfprintf		fprintf
#define tprintf			printf
#define tsnprintf		snprintf
#define tsprintf		sprintf
#define tvfprintf		vfprintf
#define tvprintf		vprintf
#define tvsprintf		vsprintf
#define tfscanf			fscanf
#define tscanf			scanf
#define tsscanf			sscanf

#define tdirent			dirent
#define tDIR			DIR

#define taccess			access
#define tchmod			chmod
#define tclosedir		closedir
#define tlink			link
#define tlstat			lstat
#define tmkdir			mkdir
#define tmkdtemp		mkdtemp
#define tmkstemp		mkstemp
#define tmktemp			mktemp
#define topendir		opendir
#define treaddir		readdir
#define treadlink		readlink
#define trealpath		realpath
#define trename			rename
#define trewinddir		rewinddir
#define trmdir			rmdir
#define tseekdir		seekdir
#define tstat			stat
#define tstatvfs		statvfs
#define tsymlink		symlink
#define ttruncate		truncate
#define tunlink			unlink
#define tutimes			utimes

#define tspawnl			_spawnl
#define tspawnle		_spawnle
#define tspawnlp		_spawnlp
#define tspawnlpe		_spawnlpe
#define tspawnv			_spawnv
#define tspawnve		_spawnve
#define tspawnvp		_spawnvp
#define tspawnvpe		_spawnvpe

typedef char tchar;
typedef unsigned char tuchar;
#endif // UNICODE

#define tstreq(a, b)		!tstrcmp(a, b)
#define tstrieq(a, b)		!tstricmp(a, b)

typedef unsigned char byte;
typedef unsigned char uchar;
typedef unsigned short word;

// process resource usage in kb / msec
struct pidstat {
    uint64_t pss;
    uint64_t rss;
    uint64_t sz;
    uint64_t stime;
    uint64_t utime;
};

// current and linear time routines
typedef uint64_t msec_t;
typedef uint64_t usec_t;

inline void time_adjust_msec(struct timespec *ts, ulong msec) {
    ulong nsec = (ulong)ts->tv_nsec + (msec % 1000UL) * 1000000UL;

    ts->tv_sec += (time_t)(msec / 1000UL);
    if (nsec >= 1000000000UL) {
	nsec -= 1000000000UL;
	++ts->tv_sec;
    }
    ts->tv_nsec = (long)nsec;
}

EXTERNC
extern BLISTER int lockfile(int fd, short type, short whence, ulong start, ulong
    len, short test);
WARN_PUSH_DISABLE(-Wshadow)
extern BLISTER int pidstat(pid_t pid, struct pidstat *psbuf);
WARN_POP()
#ifdef __linux__
extern DLL_LOCAL int pidmem(pid_t pid, struct pidstat *psbuf); // no pss
#endif
EXTERNC_

#ifdef _WIN32
// per module; initialized before statics of any file including this header
inline const ULONGLONG qpc_freq = [] {
    LARGE_INTEGER freq;

    QueryPerformanceFrequency(&freq);
    return (ULONGLONG)freq.QuadPart;
}();
// 32.32 fixed point usec per tick avoids 2 divisions per call
inline const ULONGLONG qpc_usec = (1000000ULL << 32) / qpc_freq;

static __forceinline usec_t uticks(void) {
    LARGE_INTEGER now;
    ULONGLONG ticks;

    QueryPerformanceCounter(&now);
    ticks = (ULONGLONG)now.QuadPart;
    return __umulh(ticks, qpc_usec) << 32 | ticks * qpc_usec >> 32;
}

static __forceinline msec_t mticks(void) { return uticks() / 1000; }
#elif defined(__APPLE__)
#ifdef __cplusplus
#include <mach/mach_time.h>

// 0.64 fixed point usec per tick replaces per call timebase division
inline const uint64_t mach_usec = [] {
    mach_timebase_info_data_t tb;

    mach_timebase_info(&tb);
    return (uint64_t)(((__uint128_t)tb.numer << 64) / (tb.denom * 1000ULL));
}();

static __forceinline msec_t mticks(void) {
    return (msec_t)((__uint128_t)mach_approximate_time() * mach_usec >> 64) /
	1000;
}

static __forceinline usec_t uticks(void) {
    return (usec_t)((__uint128_t)mach_absolute_time() * mach_usec >> 64);
}
#endif
#else
static __forceinline msec_t mticks(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (msec_t)ts.tv_sec * 1000 + (msec_t)ts.tv_nsec / 1000000;
}

static __forceinline usec_t uticks(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (usec_t)ts.tv_sec * 1000000 + (usec_t)ts.tv_nsec / 1000;
}
#endif

// common includes, defines and code for C++ software
#ifdef __cplusplus

#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <functional>
#include <iostream>
#include <new>
#include <string>
#include <string_view>

using namespace std;

// narrow / wide string routines
extern BLISTER wstring _achartowstring(string_view s);
extern BLISTER string _wchartoastring(wstring_view s);

inline wstring astringtowstring(string_view s) { return _achartowstring(s); }
inline string wstringtoastring(wstring_view s) { return _wchartoastring(s); }

#define achartowchar(s)		achartowstring(s).c_str()
#define achartowstring(s)	_achartowstring(s)
#define astringtoachar(s)	(s).c_str()
#define astringtowchar(s)	astringtowstring(s).c_str()
#define wchartoachar(s)		wchartoastring(s).c_str()
#define wchartoastring(s)	_wchartoastring(s)
#define wstringtoachar(s)	wstringtoastring(s).c_str()
#define wstringtowchar(s)	(s).c_str()

#ifdef UNICODE
#define achartotchar(s)		achartowchar(s)
#define achartotstring(s)	achartowstring(s)
#define astringtotchar(s)	astringtowchar(s)
#define astringtotstring(s)	astringtowstring(s)
#define tchartoachar(s)		wchartoachar(s)
#define tchartowchar(s)		(s)
#define tchartotstring(s)	wstring(s)
#define tstringtoachar(s)	wstringtoachar(s)
#define tstringtoastring(s)	wstringtoastring(s)
#define tstringtowchar(s)	wstringtowchar(s)
#define tstringtowstring(s)	(s)
#define wchartotchar(s)		(s)
#define wchartotstring(s)	wstring(s)
#define wstringtotchar(s)	wstringtowchar(s)
#define wstringtotstring(s)	(s)

#define tcerr			wcerr
#define tcin			wcin
#define tcout			wcout
#define tstreambuf		wstreambuf
#define tistream		wistream
#define tostream		wostream
#define tiostream		wiostream
#define tfstream		wfstream
#define tifstream		wifstream
#define tofstream		wofstream
#define tstringstream		wstringstream
#define tistringstream		wistringstream
#define tostringstream		wostringstream
#define tstringbuf		wstringbuf

#else

#define achartotchar(s)		(s)
#define achartotstring(s)	string(s)
#define astringtotchar(s)	astringtoachar(s)
#define astringtotstring(s)	(s)
#define tchartoachar(s)		(s)
#define tchartowchar(s)		achartowchar(s)
#define tchartotstring(s)	string(s)
#define tstringtoachar(s)	astringtoachar(s)
#define tstringtoastring(s)	(s)
#define tstringtowchar(s)	astringtowchar(s)
#define tstringtowstring(s)	astringtowstring(s)
#define wchartotchar(s)		wchartoachar(s)
#define wchartotstring(s)	wchartoastring(s)
#define wstringtotchar(s)	wstringtoachar(s)
#define wstringtotstring(s)	wstringtoastring(s)

#define tcerr			cerr
#define tcin			cin
#define tcout			cout
#define tstreambuf		streambuf
#define tistream		istream
#define tostream		ostream
#define tiostream		iostream
#define tfstream		fstream
#define tifstream		ifstream
#define tofstream		ofstream
#define tstringstream		stringstream
#define tistringstream		istringstream
#define tostringstream		ostringstream
#define tstringbuf		stringbuf
#endif

// useful string utils
template<typename T>
__forceinline T atou(const tchar *str) {
    size_t d, val = 0;

    while ((d = (size_t)(tuchar)*str - '0') <= 9) {
	size_t d2 = (size_t)(tuchar)str[1] - '0';

	if (d2 > 9) {
	    val = val * 10 + d;
	    break;
	}
	val = val * 100 + d * 10 + d2;
	str += 2;
    }
    return (T)val;
}

template<typename T>
__forceinline T atoun(const tchar *str, size_t len) {
    size_t d, val = 0;

    while (len >= 2 && (d = (size_t)(tuchar)*str - '0') <= 9) {
	size_t d2 = (size_t)(tuchar)str[1] - '0';

	if (d2 > 9)
	    return (T)(val * 10 + d);
	val = val * 100 + d * 10 + d2;
	str += 2;
	len -= 2;
    }
    if (len == 1 && (d = (size_t)(tuchar)*str - '0') <= 9)
	val = val * 10 + d;
    return (T)val;
}

template<typename T>
__forceinline T atoi(const tchar *str) {
    return *str == '-' ? (T)(~atou<size_t>(str + 1) + 1) : atou<T>(str);
}

template<typename T>
__forceinline T atod(const tchar *str) {
    return (T)tstrtod(str, nullptr);
}

template<typename T>
__forceinline T atoin(const tchar *str, size_t len) {
    return len && *str == '-' ? (T)(~atoun<size_t>(str + 1, len - 1) + 1) :
	atoun<T>(str, len);
}

// false unless all of s is a number
template<typename T>
inline bool parsenum(string_view s, T &n, int base = 10) {
    const char *end = s.data() + s.size();
    const auto [p, ec] = from_chars(s.data(), end, n, base);

    return ec == errc() && p == end;
}

inline constexpr char digit_pairs[] =
	"00010203040506070809"
	"10111213141516171819"
	"20212223242526272829"
	"30313233343536373839"
	"40414243444546474849"
	"50515253545556575859"
	"60616263646566676869"
	"70717273747576777879"
	"80818283848586878889"
	"90919293949596979899";

// wchar_t integer to_chars: digit pairs written in place
template<typename T> requires (is_integral_v<T> && !is_same_v<T, bool>)
auto to_chars(wchar_t *first, wchar_t *last, T value) {
    struct result {
	wchar_t *ptr;
	errc ec;
    };
    using U = make_unsigned_t<T>;
    U u = (U)value;
    size_t n = 1, neg = 0;
    wchar_t *end, *p;

    if constexpr (is_signed_v<T>) {
	if (value < 0) {
	    u = (U)(0 - u);
	    neg = 1;
	}
    }
    for (U t = u; t >= 10; n += 4) {
	if (t < 100) {
	    n += 1;
	    break;
	}
	if (t < 1000) {
	    n += 2;
	    break;
	}
	if (t < 10000) {
	    n += 3;
	    break;
	}
	t = (U)(t / 10000);
    }
    if (n + neg > (size_t)(last - first))
	return result{last, errc::value_too_large};
    end = p = first + neg + n;
    while (u >= 100) {
	auto const idx = (size_t)(u % 100) * 2;

	u = (U)(u / 100);
	*--p = (wchar_t)digit_pairs[idx + 1];
	*--p = (wchar_t)digit_pairs[idx];
    }
    if (u >= 10) {
	auto const idx = (size_t)u * 2;

	*--p = (wchar_t)digit_pairs[idx + 1];
	*--p = (wchar_t)digit_pairs[idx];
    } else {
	*--p = (wchar_t)('0' + u);
    }
    if (neg)
	*first = L'-';
    return result{end, errc()};
}

// wchar_t to_chars overload for non-integers and integers with a base
template<typename T, typename... A>
auto to_chars(wchar_t *first, wchar_t *last, T value, A... args) {
    struct result {
	wchar_t *ptr;
	errc ec;
    };
    const ptrdiff_t cap = last - first;

    if (cap <= 0)
	return result{last, errc::value_too_large};
    char *buf = (char *)last - cap;		// NOSONAR
    auto [char_end, char_ec] = to_chars(buf, (char *)last, value, args...);
    result r = {first, char_ec};

    if (char_ec != errc())
	return result{last, char_ec};
    for (const char *p = buf; p != char_end; ++p)
	*r.ptr++ = (wchar_t)(uchar)*p;
    return r;
}

template<typename T>
__forceinline tchar *to_str(tchar *buf, tchar *last, T val) {
    auto [end, ec] = to_chars(buf, last, val);

    if (end < last) {
	*end = '\0';
	return end;
    }
    if (buf < last)
	*buf = '\0';
    return buf;
}

// modern time(NULL) replacement
inline time_t seconds(void) {
    return chrono::system_clock::to_time_t(chrono::system_clock::now());
}

template<typename T>
concept arithmetic = is_arithmetic_v<T>;

// string comparison functions using C library and string_view
template<typename T>
concept cstr_arg = is_pointer_v<decay_t<T>> &&
    is_integral_v<remove_pointer_t<decay_t<T>>>;

// const arrays such as string literals whose length is N - 1
template<typename A>
concept const_array = is_array_v<remove_reference_t<A>> &&
    is_const_v<remove_extent_t<remove_reference_t<A>>>;

// pointers or mutable buffers whose length is only known at runtime
template<typename P>
concept cstr_ptr = !const_array<P> && is_convertible_v<decay_t<P>, const
    tchar *>;

template<typename T>
concept strview_arg = requires (const T &t) {
    typename T::value_type;
    t.data();
    t.size();
};

template<typename T>
constexpr auto strview(const T &s) {
    if constexpr (is_array_v<T> && sizeof (remove_extent_t<T>) > 1) {
	// compilers can fold strlen but not wcslen of a literal
	size_t n = 0;

	while (n < extent_v<T> && s[n])
	    ++n;
	return basic_string_view<remove_cv_t<remove_extent_t<T>>>(s, n);
    } else if constexpr (cstr_arg<T>) {
	using P = decay_t<const T>;	// keep const for char[N] literals

	return basic_string_view<remove_cv_t<remove_pointer_t<P>>>(
	    static_cast<P>(s));
    } else if constexpr (strview_arg<T>) {
	return basic_string_view<typename T::value_type>(s.data(), s.size());
    } else {
	return tstring_view(s);
    }
}

// blanks and tabs only, as in HTTP and config lists
template<typename C>
constexpr basic_string_view<C> trim(basic_string_view<C> v) {
    constexpr C ws[] = { ' ', '\t', 0 };

    v.remove_prefix(min(v.find_first_not_of(ws), v.size()));
    return v.substr(0, v.find_last_not_of(ws) + 1);
}

template<typename C>
__forceinline int cstrcmp(const C *a, const C *b) {
    if constexpr (is_same_v<C, wchar>)
	return wcscmp(a, b);
    else
	return strcmp(a, b);
}

template<typename C>
__forceinline int cstrncmp(const C *a, const C *b, size_t n) {
    if (!n)
	return 0;
    if constexpr (is_same_v<C, wchar>)
	return wcsncmp(a, b, n);
    else
	return strncmp(a, b, n);
}

// names usually differ in the first character: skip the library call
template<typename C>
__forceinline int cfirsticmp(C a, C b) {
    if constexpr (is_same_v<C, wchar>)
	return (int)towlower((wint_t)a) - (int)towlower((wint_t)b);
    else
	return tolower((uchar)a) - tolower((uchar)b);
}

template<typename C>
__forceinline int cstricmp(const C *a, const C *b) {
    int ret = cfirsticmp(*a, *b);

    if (ret)
	return ret;
    if constexpr (is_same_v<C, wchar>)
	return wcsicmp(a, b);
    else
	return stricmp(a, b);
}

template<typename C>
__forceinline int cstrnicmp(const C *a, const C *b, size_t n) {
    if (!n)
	return 0;
    int ret = cfirsticmp(*a, *b);

    if (ret)
	return ret;
    if constexpr (is_same_v<C, wchar>)
	return wcsnicmp(a, b, n);
    else
	return strnicmp(a, b, n);
}

template<typename A, typename B>
__forceinline int stringcmp(const A &a, const B &b) {
    if constexpr (cstr_arg<A> && cstr_arg<B>) {
	const auto *ap = a;
	const auto *bp = b;

	return cstrcmp(ap, bp);
    } else if constexpr (cstr_arg<A>) {
	const auto *ap = a;
	const auto bv = strview(b);
	int ret = cstrncmp(ap, bv.data(), bv.size());

	return ret ? ret : (ap[bv.size()] == '\0' ? 0 : 1);
    } else if constexpr (cstr_arg<B>) {
	return -stringcmp(b, a);	// NOSONAR
    } else {
	return strview(a).compare(strview(b));
    }
}

template<typename A, typename B>
__forceinline int stringicmp(const A &a, const B &b) {
    if constexpr (cstr_arg<A> && cstr_arg<B>) {
	const auto *ap = a;
	const auto *bp = b;

	return cstricmp(ap, bp);
    } else if constexpr (cstr_arg<A>) {
	const auto *ap = a;
	const auto bv = strview(b);
	int ret = cstrnicmp(ap, bv.data(), bv.size());

	return ret ? ret : (ap[bv.size()] == '\0' ? 0 : 1);
    } else if constexpr (cstr_arg<B>) {
	return -stringicmp(b, a);	// NOSONAR
    } else {
	const auto av = strview(a);
	const auto bv = strview(b);
	size_t asz = av.size(), bsz = bv.size();
	int ret = cstrnicmp(av.data(), bv.data(), asz < bsz ? asz : bsz);

	return ret ? ret : (asz < bsz ? -1 : (asz > bsz ? 1 : 0));
    }
}

template<typename A, typename B>
__forceinline bool stringeq(const A &a, const B &b) {
    if constexpr (cstr_arg<A> && cstr_arg<B>) {
	const auto *ap = a;
	const auto *bp = b;

	return *ap == *bp && !cstrcmp(ap, bp);
    } else if constexpr (cstr_arg<A>) {
	const auto *ap = a;
	const auto bv = strview(b);

	return !cstrncmp(ap, bv.data(), bv.size()) && ap[bv.size()] == '\0';
    } else if constexpr (cstr_arg<B>) {
	return stringeq(b, a);	// NOSONAR
    } else {
	return strview(a) == strview(b);
    }
}

template<typename A, typename B>
__forceinline bool stringieq(const A &a, const B &b) {
    if constexpr (cstr_arg<A> && cstr_arg<B>) {
	const auto *ap = a;
	const auto *bp = b;

	return !cstricmp(ap, bp);
    } else if constexpr (cstr_arg<A>) {
	const auto *ap = a;
	const auto bv = strview(b);

	return !cstrnicmp(ap, bv.data(), bv.size()) && ap[bv.size()] == '\0';
    } else if constexpr (cstr_arg<B>) {
	return stringieq(b, a);	// NOSONAR
    } else {
	const auto av = strview(a);
	const auto bv = strview(b);

	return av.size() == bv.size() && !cstrnicmp(av.data(), bv.data(),
	    av.size());
    }
}

template<typename A, typename B>
__forceinline bool stringless(const A &a, const B &b) {
    return stringcmp(a, b) < 0;
}

// string comparison functors
struct streq {
    using is_transparent = void;
    template<typename T1, typename T2>
    bool operator ()(const T1 &a, const T2 &b) const { return stringeq(a, b); }
};

struct strieq {
    using is_transparent = void;
    template<typename T1, typename T2>
    bool operator ()(const T1 &a, const T2 &b) const { return stringieq(a, b); }
};

struct strless {
    using is_transparent = void;
    template<typename T1, typename T2>
    bool operator ()(const T1 &a, const T2 &b) const {
	return stringless(a, b);
    }
};

struct striless {
    using is_transparent = void;
    template<typename T1, typename T2>
    bool operator ()(const T1 &a, const T2 &b) const {
	return stringicmp(a, b) < 0;
    }
};

// Bernstein string hash with transform
using strhash_t = uint64_t;

template<typename T, class F>
__forceinline constexpr strhash_t bernsteininline(const T *s, size_t len,
    F xfrm) {
    size_t i;
    strhash_t r0 = 5381, r1 = 5381, ret;

    for (i = 0; i + 4 <= len; i += 4) {
	r0 = ((r0 << 5) + r0) ^ (strhash_t)xfrm(s[i]);
	r1 = ((r1 << 5) + r1) ^ (strhash_t)xfrm(s[i + 1]);
	r0 = ((r0 << 5) + r0) ^ (strhash_t)xfrm(s[i + 2]);
	r1 = ((r1 << 5) + r1) ^ (strhash_t)xfrm(s[i + 3]);
    }
    ret = r0 ^ r1;
    for (; i < len; ++i)
	ret = ((ret << 5) + ret) ^ (strhash_t)xfrm(s[i]);
    return ret;
}

template<typename T, class F>
__forceinline constexpr strhash_t bernsteininline(const T *s, F xfrm) {
    T c0, c1, c2, c3;
    strhash_t r0 = 5381, r1 = 5381, ret;

    while ((c0 = s[0]) && (c1 = s[1]) && (c2 = s[2]) && (c3 = s[3])) {
	r0 = ((r0 << 5) + r0) ^ (strhash_t)xfrm(c0);
	r1 = ((r1 << 5) + r1) ^ (strhash_t)xfrm(c1);
	r0 = ((r0 << 5) + r0) ^ (strhash_t)xfrm(c2);
	r1 = ((r1 << 5) + r1) ^ (strhash_t)xfrm(c3);
	s += 4;
    }
    ret = r0 ^ r1;
    for (; *s; ++s)
	ret = ((ret << 5) + ret) ^ (strhash_t)xfrm(*s);
    return ret;
}

template<typename T, class F>
constexpr strhash_t bernsteincall(const T *s, size_t len, F xfrm) {
    return bernsteininline(s, len, xfrm);
}

template<typename T, class F>
constexpr strhash_t bernsteincall(const T *s, F xfrm) {
    return bernsteininline(s, xfrm);
}

// inline constant data such as literals so the optimizer folds their hash
template<typename T, class F = decltype([](T c) { return c; })>
__forceinline constexpr strhash_t bernstein_hash(const T *s, size_t len,
    F xfrm = {}) {
#ifndef __OPTIMIZE_SIZE__
    // cppcheck-suppress duplicateExpression
    if (CONSTANT_P(len) && CONSTANT_P(*s))
	return bernsteininline(s, len, xfrm);
#endif
    return bernsteincall(s, len, xfrm);
}

// pointers and mutable buffers; const arrays use the overload below
template<typename P, typename T = remove_cvref_t<remove_pointer_t<decay_t<P>>>,
    class F = decltype([](T c) { return c; })> requires (!const_array<P> &&
    is_pointer_v<decay_t<P>> && invocable<F, T>)
__forceinline constexpr strhash_t bernstein_hash(P &&p, F xfrm = {}) {
    const T *s = std::forward<P>(p);

#ifndef __OPTIMIZE_SIZE__
    if (CONSTANT_P(*s))
	return bernsteininline(s, xfrm);
#endif
    return bernsteincall(s, xfrm);
}

// compile-time version for string literals and partially filled arrays
template<typename T, size_t N, class F = decltype([](T c) { return c; })>
    requires invocable<F, T>
constexpr strhash_t bernstein_hash(T const (&s)[N], F xfrm = {}) {
    static_assert(N > 0, "string literal required");
    return bernstein_hash(s, char_traits<T>::length(s), xfrm);
}

template<typename T>
constexpr auto ascii_fold = [](T c) {
    using U = make_unsigned_t<T>;

    return (T)(c | (T)((U)(c - 'A') <= (U)('Z' - 'A') ? 0x20 : 0));
};
constexpr auto unicode_fold = [](wchar c) {
    // towlower() to match wcsicmp; not constexpr so fold ASCII inline
    if (c < 0x80)
	return c >= L'A' && c <= L'Z' ? (wchar)(c + (L'a' - L'A')) : c;
    if consteval {
	return c;
    } else {
	return (wchar)towlower((wint_t)c);
    }
};

// rapidhash for arbitrary binary data - 64*64 -> 128 bit multiply
__forceinline constexpr void rapidmum(strhash_t &a, strhash_t &b) {
#if defined(__SIZEOF_INT128__)
    __uint128_t r = (__uint128_t)a * b;

    a = (strhash_t)r;
    b = (strhash_t)(r >> 64);
#else
#ifdef _MSC_VER
    if !consteval {
	strhash_t hi;

	a = _umul128(a, b, &hi);
	b = hi;
	return;
    }
#endif
    strhash_t a_lo = (uint32_t)a, a_hi = a >> 32;
    strhash_t b_lo = (uint32_t)b, b_hi = b >> 32;
    strhash_t ll = a_lo * b_lo, lh = a_lo * b_hi, hl = a_hi * b_lo;
    strhash_t mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl;

    a = (mid << 32) | (uint32_t)ll;
    b = a_hi * b_hi + (lh >> 32) + (hl >> 32) + (mid >> 32);
#endif
}

__forceinline constexpr strhash_t rapidmix(strhash_t a, strhash_t b) {
    rapidmum(a, b);
    return a ^ b;
}

// ASCII A-Z to a-z in every byte of an integer
template<typename U>
constexpr U rapidfold(U x) {
    constexpr U ones = (U)(~(U)0 / 255);
    U h = x & (ones * 0x7f);
    U upper = ~x & ((h + ones * (0x7f - 'Z')) ^ (h + ones * (0x80 - 'A'))) &
	(ones * 0x80);

    return x | (upper >> 2);
}

// little endian unaligned loads usable in constant expressions
template<bool fold = false, typename U = strhash_t, typename B>
constexpr U rapidload(const B *p) {
    U u = 0;

    if consteval {
	// The hash's length branches only call this with sizeof (U) bytes left.
	for (size_t i = 0; i < sizeof (U); ++i)
	    u |= (U)(uint8_t)p[i] << (i * 8);	// NOSONAR
    } else {
	memcpy(&u, p, sizeof (u));
	if constexpr (endian::native == endian::big)
	    u = byteswap(u);
    }
    if constexpr (fold)
	u = rapidfold(u);
    return u;
}

inline constexpr strhash_t RAPID_SECRET0 = 0x9e3779b97f4a7c15ULL;
inline constexpr strhash_t RAPID_SECRET[] = {
    0x2d358dccaa6c78a5ULL, 0x8bb84b93962eacc9ULL, 0x4b33a62ed433d4a3ULL,
    0x4d5a2da51de1aa47ULL, 0xa0761d6478bd642fULL, 0xe7037ed1a0b428dbULL,
    0x90ed1765281c388cULL, 0xaaaaaaaaaaaaaaaaULL
};

// fold = ASCII case insensitive
template<bool fold, typename B>
constexpr strhash_t rapidbyte(const B *p) {
    if constexpr (fold)
	return (uint8_t)ascii_fold<B>(*p);
    else
	return (uint8_t)*p;
}

// rapidhash V3 Micro (bit exact) after rapid_hash premixes the seed
template<bool fold, typename B>
__forceinline constexpr strhash_t rapidinline(const B *p, size_t len,
    strhash_t seed) {
    const strhash_t *secret = RAPID_SECRET;
    strhash_t a, b;

    if (LIKELY(len <= 16)) {
	if (LIKELY(len >= 4)) {
	    seed ^= len;
	    if (len >= 8) {
		a = rapidload<fold>(p);
		b = rapidload<fold>(p + len - 8);
	    } else {
		a = rapidload<fold, uint32_t>(p);
		b = rapidload<fold, uint32_t>(p + len - 4);
	    }
	} else if (len > 0) {
	    a = (rapidbyte<fold>(p) << 45) | rapidbyte<fold>(p + len - 1);
	    b = rapidbyte<fold>(p + (len >> 1));
	} else {
	    a = b = 0;
	}
    } else {
	if (len > 80) {
	    strhash_t see1 = seed, see2 = seed, see3 = seed, see4 = seed;

	    do {
		seed = rapidmix(rapidload<fold>(p) ^ secret[0],
		    rapidload<fold>(p + 8) ^ seed);
		see1 = rapidmix(rapidload<fold>(p + 16) ^ secret[1],
		    rapidload<fold>(p + 24) ^ see1);
		see2 = rapidmix(rapidload<fold>(p + 32) ^ secret[2],
		    rapidload<fold>(p + 40) ^ see2);
		see3 = rapidmix(rapidload<fold>(p + 48) ^ secret[3],
		    rapidload<fold>(p + 56) ^ see3);
		see4 = rapidmix(rapidload<fold>(p + 64) ^ secret[4],
		    rapidload<fold>(p + 72) ^ see4);
		p += 80;
		len -= 80;
	    } while (len > 80);
	    seed ^= see1 ^ see2 ^ see3 ^ see4;
	}
	if (len > 16) {
	    seed = rapidmix(rapidload<fold>(p) ^ secret[2],
		rapidload<fold>(p + 8) ^ seed);
	    if (len > 32) {
		seed = rapidmix(rapidload<fold>(p + 16) ^ secret[2],
		    rapidload<fold>(p + 24) ^ seed);
		if (len > 48) {
		    seed = rapidmix(rapidload<fold>(p + 32) ^ secret[1],
			rapidload<fold>(p + 40) ^ seed);
		    if (len > 64)
			seed = rapidmix(rapidload<fold>(p + 48) ^ secret[1],
			    rapidload<fold>(p + 56) ^ seed);
		}
	    }
	}
	a = rapidload<fold>(p + len - 16) ^ len;
	b = rapidload<fold>(p + len - 8);
    }
    a ^= secret[1];
    b ^= seed;
    rapidmum(a, b);
    return rapidmix(a ^ secret[7], b ^ secret[1] ^ len);
}

template<bool fold, typename B>
constexpr strhash_t rapidcall(const B *p, size_t len, strhash_t sd) {
    return rapidinline<fold>(p, len, sd);
}

// inline constant data such as literals so the optimizer folds their hash
template<bool fold = false, typename B> requires (sizeof (B) == 1)
__forceinline constexpr strhash_t rapid_hash(const B *p, size_t len,
    strhash_t sd = 0) {
    // premixed here so the usual constant seed folds
    sd ^= rapidmix(sd ^ RAPID_SECRET[2], RAPID_SECRET[1]);
#ifndef __OPTIMIZE_SIZE__	// -Os will not fold the inlined code
    // cppcheck-suppress duplicateExpression
    if (CONSTANT_P(len) && CONSTANT_P(*p))
	return rapidinline<fold>(p, len, sd);
#endif
    return rapidcall<fold>(p, len, sd);
}

inline strhash_t rapid_hash(const void *data, size_t len, strhash_t seed = 0) {
    return rapid_hash((const uint8_t *)data, len, seed);
}

// wide case folding needs towlower per char so uses bernstein_hash
template<bool icase = false, typename T, class F = decltype([](T c) {
    return c; })>
__forceinline constexpr strhash_t charhash(const T *s, size_t len,
    [[maybe_unused]] F xfrm = {}) {
    if constexpr (sizeof (T) == 1) {
	return rapid_hash<icase>(s, len);
    } else if constexpr (icase) {
	return bernstein_hash(s, len, xfrm);
    } else {
	if consteval {
	    string b;	// native byte order to match the runtime hash

	    for (size_t i = 0; i < len; ++i) {
		auto a = bit_cast<array<char, sizeof (T)>>(s[i]);

		b.append(a.data(), a.size());
	    }
	    return rapid_hash(b.data(), b.size());
	} else {
	    return rapid_hash((const char *)s, len * sizeof (T));
	}
    }
}

// case folding of the wide character bernstein_hash
template<typename T>
constexpr auto ifold = [] {
    if constexpr (is_same_v<T, wchar>) {
	return unicode_fold;
    } else {
	return ascii_fold<T>;
    }
}();

// literal key with compile time length and hash; runtime keys hash on lookup
// implicit by design so literals and strings pass directly as lookup keys
template<typename C, bool icase>
class basic_strkey: public basic_string_view<C> {
public:
    template<size_t N>
    // cppcheck-suppress noExplicitConstructor
    consteval basic_strkey(const C (&s)[N]):	// NOSONAR
	basic_string_view<C>(strview(s)), hash(keyhash(strview(s))) {}
    template<typename K> requires (!const_array<K> &&
	!same_as<remove_cvref_t<K>, basic_strkey> &&
	is_convertible_v<K, basic_string_view<C>>)
    // cppcheck-suppress noExplicitConstructor
    // NOLINTNEXTLINE(runtime/explicit)
    constexpr basic_strkey(K &&s):	// NOSONAR
	basic_string_view<C>(std::forward<K>(s)) {}

    strhash_t hash = 0;

private:
    static consteval strhash_t keyhash(basic_string_view<C> s) {
	if constexpr (!icase) {
	    return charhash(s.data(), s.size());
	} else {
	    // towlower() is runtime only so wide non ASCII keys hash later
	    if constexpr (sizeof (C) > 1) {
		for (C c : s) {
		    if ((make_unsigned_t<C>)c >= 0x80)
			return 0;
		}
	    }
	    return charhash<true>(s.data(), s.size(), ifold<C>);
	}
    }
};

template<typename T, bool icase>
concept strkey_of = derived_from<T, basic_strkey<typename T::value_type,
    icase>>;

using strikey = basic_strkey<tchar, true>;
using strkey = basic_strkey<tchar, false>;

// literal only strkey for callers that keep the pointer
class strlit: public strkey {
public:
    template<size_t N>
    // cppcheck-suppress noExplicitConstructor
    consteval strlit(const tchar (&s)[N]): strkey(s) {}	// NOSONAR
};

template<typename T>
__forceinline constexpr strhash_t stringhash(const T &s) {
    if constexpr (strkey_of<T, false>) {
	if (s.hash)
	    return s.hash;
    }

    const auto v = strview(s);

    return charhash(v.data(), v.size());
}

template<typename T>
__forceinline constexpr strhash_t stringiasciihash(const T &s) {
    const auto v = strview(s);

    return charhash<true>(v.data(), v.size(), ascii_fold<typename
	decltype (v)::value_type>);
}

template<typename T>
__forceinline constexpr strhash_t stringihash(const T &s) {
    if constexpr (strkey_of<T, true>) {
	if (s.hash)
	    return s.hash;
    }

    const auto v = strview(s);

    return charhash<true>(v.data(), v.size(), ifold<typename
	decltype (v)::value_type>);
}

template<class C>
struct ptrhash {
    // heap addresses have constant low bits that power-of-2 tables would mask
    constexpr size_t operator ()(const C *p) const {
	return (size_t)rapidmix((strhash_t)(uintptr_t)p, RAPID_SECRET0);
    }
};

struct llonghash {
    constexpr size_t operator ()(llong l) const {
	if constexpr (sizeof (size_t) == 4)
	    return (size_t)((l >> 32) ^ l);
	else
	    return (size_t)l;
    }
};

struct ullonghash {
    constexpr size_t operator ()(ullong u) const {
	if constexpr (sizeof (size_t) == 4)
	    return (size_t)((u >> 32) ^ u);
	else
	    return (size_t)u;
    }
};

struct strhash {
    using is_transparent = void;
    template<typename T>
    constexpr size_t operator ()(const T &s) const { return stringhash(s); }
};

struct striasciihash {
    using is_transparent = void;
    template<typename T>
    constexpr size_t operator ()(const T &s) const {
	return stringiasciihash(s);
    }
};

struct strihash {
    using is_transparent = void;
    template<typename T>
    constexpr size_t operator ()(const T &s) const { return stringihash(s); }
};

// prohibit object copies by subclassing this
class BLISTER nocopy {
public:
    nocopy(const nocopy &) = delete;
    nocopy(nocopy &&) = delete;
    nocopy & operator =(const nocopy &) = delete;
    nocopy & operator =(nocopy &&) = delete;

protected:
    nocopy() = default;
    ~nocopy() = default;
};

// fast single linked object list
template<class C>
class BLISTER_TEMPLATE ObjectList: nocopy {
public:
    struct BLISTER_TEMPLATE Node: nocopy {
	Node() = default;

	C *next = nullptr;
    };

    class BLISTER const_iterator {
    public:
	__forceinline explicit const_iterator(const C *c): cur(c) {}
	__forceinline const C &operator *() const { return *cur; }
	__forceinline const C *operator ->() const { return cur; }
	__forceinline const_iterator &operator ++() {
	    cur = cur->next;
	    return *this;
	}
	__forceinline const_iterator operator ++(int) {
	    const_iterator tmp(*this);

	    cur = cur->next;
	    return tmp;
	}
	bool operator ==(const const_iterator &it) const = default;

    private:
	const C *cur;
    };

    ObjectList() = default;

    __forceinline bool operator !(void) const { return front == nullptr; }
    __forceinline explicit operator bool(void) const {
	return front != nullptr;
    }
    __forceinline const_iterator begin(void) const {
	return const_iterator(front);
    }
    __forceinline bool empty(void) const { return front == nullptr; }
    __forceinline const_iterator end(void) const {
	return const_iterator(nullptr);
    }
    __forceinline C *peek(void) const { return front; }

    void erase(void) { back = front = nullptr; }
    void free(void) {
	C *c = front;

	back = front = nullptr;
	while (c) {
	    C *next = c->next;

	    delete c;
	    c = next;
	}
    }
    bool pop(C &obj) {
	if (front == &obj) {
	    if ((front = obj.next) == nullptr)
		back = nullptr;
	    obj.next = nullptr;
	    return true;
	}
	for (C *p = front; LIKELY(p); p = p->next) {
	    if (UNLIKELY(p->next == &obj)) {
		if ((p->next = obj.next) == nullptr)
		    back = p;
		obj.next = nullptr;
		return true;
	    }
	}
	return false;
    }
    C *pop_back(void) {
	C *obj = back;

	if (front == back) {
	    front = back = nullptr;
	} else {
	    C *p = front;

	    while (LIKELY(p->next != back))
		p = p->next;
	    back = p;
	    back->next = nullptr;
	}
	return obj;
    }
    __forceinline C *pop_front(void) {
	C *obj = front;

	if ((front = obj->next) == nullptr)
	    back = nullptr;
	else
	    obj->next = nullptr;
	return obj;
    }
    __forceinline void push_back(C &obj) {
	obj.next = nullptr;
	if (front) {
	    back->next = &obj;
	    back = &obj;
	} else {
	    back = front = &obj;
	}
    }
    void push_back(ObjectList &lst) {
	if (!lst.front)
	    return;
	if (back)
	    back->next = lst.front;
	else
	    front = lst.front;
	back = lst.back;
	lst.front = lst.back = nullptr;
    }
    __forceinline void push_front(C &obj) {
	if ((obj.next = front) == nullptr)
	    back = &obj;
	front = &obj;
    }
    void push_front(ObjectList &lst) {
	if (lst.back) {
	    if (front)
		lst.back->next = front;
	    else
		back = lst.back;
	    front = lst.front;
	    lst.front = lst.back = nullptr;
	}
    }

protected:
    C *back = nullptr, *front = nullptr;
};

// default non-atomic size-counter policy for SizedObjectList
class ObjectListSize {
public:
    __forceinline uint get(void) const { return n; }
    __forceinline void add(uint v) { n += v; }
    __forceinline void dec(void) { --n; }
    __forceinline void inc(void) { ++n; }
    __forceinline void zero(void) { n = 0; }

private:
    uint n = 0;
};

// ObjectList with size counter
template<class C, class Size = ObjectListSize>
class BLISTER_TEMPLATE SizedObjectList: public ObjectList<C> {
public:
    using Base = ObjectList<C>;

    __forceinline bool empty(void) const { return sz.get() == 0; }
    __forceinline uint size(void) const { return sz.get(); }

    void erase(void) { Base::erase(); sz.zero(); }
    void free(void) { Base::free(); sz.zero(); }
    __forceinline bool pop(C &obj) {
	bool removed = Base::pop(obj);

	if (LIKELY(removed))
	    sz.dec();
	return removed;
    }
    __forceinline C *pop_back(void) {
	C *obj = Base::pop_back();

	if (LIKELY(obj))
	    sz.dec();
	return obj;
    }
    __forceinline C *pop_front(void) {
	C *obj = Base::pop_front();

	sz.dec();
	return obj;
    }
    __forceinline void push_back(C &obj) { Base::push_back(obj); sz.inc(); }
    __forceinline void push_front(C &obj) { Base::push_front(obj); sz.inc(); }
    void push_back(SizedObjectList &lst) {
	Base::push_back(lst);
	sz.add(lst.size());
	lst.sz.zero();
    }
    void push_front(SizedObjectList &lst) {
	Base::push_front(lst);
	sz.add(lst.size());
	lst.sz.zero();
    }

protected:
    Size sz;
};

template<class C>
struct BLISTER_TEMPLATE ObjectListNode: ObjectList<ObjectListNode<C>>::Node {
    __forceinline explicit ObjectListNode(const C &c): val(c) {}
    __forceinline explicit ObjectListNode(C &&c): val(std::move(c)) {}

    C val;
};

#endif

#endif // stdapi_h
