#ifndef VIBESLAYER_SYSCALL_H
#define VIBESLAYER_SYSCALL_H

/*
 * Linux direct inline-assembly syscall wrappers (`x86_64` LP64 and `aarch64` LP64)
 * with portable syscall/libc fallbacks for other targets or when `VS_DIRECT_SYSCALLS` == 0.
 *
 * Security purpose: bypasses userland GOT/PLT interposition on `openat`, `read`,
 * `pread64`, `readlinkat`, `ptrace`, `prctl`, `mprotect`, `mmap`, `clock_gettime`,
 * `memfd_create`, `fchmod`, `fcntl`, `execveat`, and `exit_group`.
 */

#ifdef __linux__

#if !defined(__LP64__)
#error "vs_syscall.h requires an LP64 Linux target (64-bit long for syscall offsets)"
#endif

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef VS_DIRECT_SYSCALLS
#define VS_DIRECT_SYSCALLS 1
#endif

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP 16
#endif
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif

#ifndef SYS_memfd_create
#if defined(__x86_64__) && defined(__LP64__)
#define SYS_memfd_create 319
#elif defined(__aarch64__) && defined(__LP64__)
#define SYS_memfd_create 279
#endif
#endif

#ifndef SYS_execveat
#if defined(__x86_64__) && defined(__LP64__)
#define SYS_execveat 322
#elif defined(__aarch64__) && defined(__LP64__)
#define SYS_execveat 281
#endif
#endif

#if VS_DIRECT_SYSCALLS && defined(__x86_64__) && defined(__LP64__) && (defined(__GNUC__) || defined(__clang__))

static inline long vs_raw_syscall1(long n, long a1) {
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

static inline long vs_raw_syscall2(long n, long a1, long a2) {
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

static inline long vs_raw_syscall3(long n, long a1, long a2, long a3) {
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

static inline long vs_raw_syscall4(long n, long a1, long a2, long a3, long a4) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

static inline long vs_raw_syscall5(long n, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

static inline long vs_raw_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "cc", "memory"
    );
    return ret;
}

#elif VS_DIRECT_SYSCALLS && defined(__aarch64__) && defined(__LP64__) && (defined(__GNUC__) || defined(__clang__))

static inline long vs_raw_syscall1(long n, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8) : "cc", "memory");
    return x0;
}

static inline long vs_raw_syscall2(long n, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "cc", "memory");
    return x0;
}

static inline long vs_raw_syscall3(long n, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "cc", "memory");
    return x0;
}

static inline long vs_raw_syscall4(long n, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "cc", "memory");
    return x0;
}

static inline long vs_raw_syscall5(long n, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "cc", "memory");
    return x0;
}

static inline long vs_raw_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "cc", "memory");
    return x0;
}

#else

static inline long vs_wrap_libc_rc(long rc) {
    if (rc == -1L) {
        return (errno > 0) ? -(long)errno : -EIO;
    }
    return rc;
}

static inline long vs_raw_syscall1(long n, long a1) {
    return vs_wrap_libc_rc(syscall(n, a1));
}
static inline long vs_raw_syscall2(long n, long a1, long a2) {
    return vs_wrap_libc_rc(syscall(n, a1, a2));
}
static inline long vs_raw_syscall3(long n, long a1, long a2, long a3) {
    return vs_wrap_libc_rc(syscall(n, a1, a2, a3));
}
static inline long vs_raw_syscall4(long n, long a1, long a2, long a3, long a4) {
    return vs_wrap_libc_rc(syscall(n, a1, a2, a3, a4));
}
static inline long vs_raw_syscall5(long n, long a1, long a2, long a3, long a4, long a5) {
    return vs_wrap_libc_rc(syscall(n, a1, a2, a3, a4, a5));
}
static inline long vs_raw_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    return vs_wrap_libc_rc(syscall(n, a1, a2, a3, a4, a5, a6));
}

#endif

static inline long vs_sys_openat(int dirfd, const char *pathname, int flags, unsigned int mode) {
    return vs_raw_syscall4(SYS_openat, (long)dirfd, (long)pathname, (long)flags, (long)mode);
}

static inline long vs_sys_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    return vs_raw_syscall4(SYS_readlinkat, (long)dirfd, (long)pathname, (long)buf, (long)bufsiz);
}

static inline long vs_sys_read(int fd, void *buf, size_t count) {
    return vs_raw_syscall3(SYS_read, (long)fd, (long)buf, (long)count);
}

static inline long vs_sys_pread64(int fd, void *buf, size_t count, int64_t offset) {
    return vs_raw_syscall4(SYS_pread64, (long)fd, (long)buf, (long)count, (long)offset);
}

static inline long vs_sys_write(int fd, const void *buf, size_t count) {
    return vs_raw_syscall3(SYS_write, (long)fd, (long)buf, (long)count);
}

static inline long vs_sys_close(int fd) {
    return vs_raw_syscall1(SYS_close, (long)fd);
}

static inline long vs_sys_lseek(int fd, int64_t offset, int whence) {
    return vs_raw_syscall3(SYS_lseek, (long)fd, (long)offset, (long)whence);
}

static inline long vs_sys_fchmod(int fd, unsigned int mode) {
    return vs_raw_syscall2(SYS_fchmod, (long)fd, (long)mode);
}

static inline void *vs_sys_mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t off) {
#if defined(__x86_64__) || defined(__aarch64__)
    long r = vs_raw_syscall6(SYS_mmap, (long)addr, (long)len, (long)prot, (long)flags, (long)fd, (long)off);
    if (r < 0 && r > -4096L) {
        return MAP_FAILED;
    }
    return (void *)(uintptr_t)r;
#else
    /* Fallback LP64 targets (e.g. s390x where SYS_mmap takes an arg-struct pointer) use libc mmap(). */
    return mmap(addr, len, prot, flags, fd, (off_t)off);
#endif
}

static inline long vs_sys_mprotect(void *addr, size_t len, int prot) {
    return vs_raw_syscall3(SYS_mprotect, (long)addr, (long)len, (long)prot);
}

static inline long vs_sys_munmap(void *addr, size_t len) {
    return vs_raw_syscall2(SYS_munmap, (long)addr, (long)len);
}

static inline long vs_sys_mlock(const void *addr, size_t len) {
    return vs_raw_syscall2(SYS_mlock, (long)addr, (long)len);
}

static inline long vs_sys_munlock(const void *addr, size_t len) {
    return vs_raw_syscall2(SYS_munlock, (long)addr, (long)len);
}

static inline long vs_sys_madvise(void *addr, size_t len, int advice) {
    return vs_raw_syscall3(SYS_madvise, (long)addr, (long)len, (long)advice);
}

static inline long vs_sys_prctl(int option, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5) {
    return vs_raw_syscall5(SYS_prctl, (long)option, (long)a2, (long)a3, (long)a4, (long)a5);
}

static inline long vs_sys_ptrace(long request, long pid, void *addr, void *data) {
    return vs_raw_syscall4(SYS_ptrace, request, pid, (long)addr, (long)data);
}

static inline long vs_sys_disable_core_dumps(void) {
#ifdef SYS_prlimit64
    struct {
        uint64_t rlim_cur;
        uint64_t rlim_max;
    } zero_rl64 = { 0ULL, 0ULL };
    return vs_raw_syscall4(SYS_prlimit64, 0L, (long)RLIMIT_CORE, (long)&zero_rl64, 0L);
#else
    struct rlimit zero_rl = { 0, 0 };
    return (setrlimit(RLIMIT_CORE, &zero_rl) == 0) ? 0L : -1L;
#endif
}

static inline int vs_sys_clock_mono_ns(uint64_t *out_ns) {
    if (!out_ns) return -1;
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    long r = vs_raw_syscall2(SYS_clock_gettime, (long)CLOCK_MONOTONIC, (long)&ts);
    if (r != 0L) return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) return -1;
    if ((uint64_t)ts.tv_sec > (UINT64_MAX - 1000000000ULL) / 1000000000ULL) return -1;
    *out_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
}

static inline long vs_sys_memfd_create(const char *name, unsigned int flags) {
#ifdef SYS_memfd_create
    return vs_raw_syscall2(SYS_memfd_create, (long)name, (long)flags);
#else
    (void)name;
    (void)flags;
    return -ENOSYS;
#endif
}

static inline long vs_sys_fcntl(int fd, int cmd, long arg) {
    return vs_raw_syscall3(SYS_fcntl, (long)fd, (long)cmd, arg);
}

static inline long vs_sys_execveat(int dirfd, const char *pathname, char *const argv[], char *const envp[], int flags) {
#ifdef SYS_execveat
    return vs_raw_syscall5(SYS_execveat, (long)dirfd, (long)pathname, (long)argv, (long)envp, (long)flags);
#else
    (void)dirfd;
    (void)pathname;
    (void)argv;
    (void)envp;
    (void)flags;
    return -ENOSYS;
#endif
}

static inline void vs_sys_exit_group(int code) {
    (void)vs_raw_syscall1(SYS_exit_group, (long)code);
    for (;;) {
        (void)vs_raw_syscall1(SYS_exit, (long)code);
    }
}

static inline int vs_sys_write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        long w = vs_sys_write(fd, p + off, len - off);
        if (w <= 0) {
            if (w == -EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

#endif /* __linux__ */
#endif /* VIBESLAYER_SYSCALL_H */
