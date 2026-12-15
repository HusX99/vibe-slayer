#ifndef VIBESLAYER_MACOS_GUARDS_H
#define VIBESLAYER_MACOS_GUARDS_H

#ifdef __APPLE__

#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
#include <libkern/OSCacheControl.h>
#include "vs_util.h"
#include "vibeslayer.h"

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif

/* Policy flags (must stay 100% bit-identical to vibeslayer-suite/src/products/native.js). */
#define VS_POL_ENCRYPT_TEXT      (1U << 0)
#define VS_POL_OBF_STRINGS       (1U << 1)
#define VS_POL_BIND_RODATA       (1U << 2)
#define VS_POL_ANTI_DEBUG        (1U << 3)
#define VS_POL_ANTI_PRELOAD      (1U << 4)
#define VS_POL_ANTI_INSTRUMENT   (1U << 5)
#define VS_POL_TIMING_GUARD      (1U << 6)
#define VS_POL_STDIN_ONLY        (1U << 7)
#define VS_POL_WIPE_AFTER_EXEC   (1U << 8)
#define VS_POL_DIRECT_SYSCALLS   (1U << 9)

#if VS_OBF_STRINGS
#define VS_DECODE_STR(dst, name) \
    vs_deobf_str_ex((dst), VS_S_##name, VS_S_##name##_LEN, VS_S_##name##_KEY, VS_S_##name##_MUL, VS_S_##name##_ADD)
#else
#define VS_DECODE_STR(dst, name) \
    do { \
        memcpy((dst), VS_S_##name, VS_S_##name##_LEN); \
        (dst)[VS_S_##name##_LEN] = '\0'; \
    } while (0)
#endif

static volatile uint32_t vs_mac_preinit_env_ok = 0U;
static volatile uint32_t vs_mac_init_ran = 0U;

static inline void vs_put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void vs_put_u64_le(uint8_t *p, uint64_t v) {
    for (size_t i = 0U; i < 8U; i++) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xFFULL);
    }
}

static inline char vs_ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int vs_mem_contains_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (!hay || !needle || needle_len == 0U || hay_len < needle_len) return 0;
    for (size_t i = 0U; i + needle_len <= hay_len; i++) {
        size_t j = 0U;
        while (j < needle_len && vs_ascii_lower(hay[i + j]) == vs_ascii_lower(needle[j])) {
            j++;
        }
        if (j == needle_len) return 1;
    }
    return 0;
}

static inline int vs_mac_is_hostile_env_entry(const char *entry, size_t len) {
    /* Match ALL DYLD_* / Malloc* / MALLOC_* / LD_PRELOAD= variables via obfuscated prefixes. */
    char p_dyld[8], p_m1[12], p_m2[12], p_ld[16];
    VS_DECODE_STR(p_dyld, CENV_DYLD_);
    VS_DECODE_STR(p_m1, CENV_MALLOC_MIXED);
    VS_DECODE_STR(p_m2, CENV_MALLOC_);
    VS_DECODE_STR(p_ld, ENV_LD_PRELOAD);

    int hit = 0;
    if ((len >= VS_S_CENV_DYLD__LEN && memcmp(entry, p_dyld, VS_S_CENV_DYLD__LEN) == 0) ||
        (len >= VS_S_CENV_MALLOC_MIXED_LEN && memcmp(entry, p_m1, VS_S_CENV_MALLOC_MIXED_LEN) == 0) ||
        (len >= VS_S_CENV_MALLOC__LEN && memcmp(entry, p_m2, VS_S_CENV_MALLOC__LEN) == 0) ||
        (len > VS_S_ENV_LD_PRELOAD_LEN && entry[VS_S_ENV_LD_PRELOAD_LEN] == '=' &&
         memcmp(entry, p_ld, VS_S_ENV_LD_PRELOAD_LEN) == 0)) {
        hit = 1;
    }

    vs_secure_zero(p_dyld, sizeof(p_dyld));
    vs_secure_zero(p_m1, sizeof(p_m1));
    vs_secure_zero(p_m2, sizeof(p_m2));
    vs_secure_zero(p_ld, sizeof(p_ld));
    return hit;
}

static inline int vs_mac_scan_environ(void) {
    char ***envp = _NSGetEnviron();
    if (!envp || !*envp) return 1;
    for (char **ep = *envp; *ep != NULL; ep++) {
        if (vs_mac_is_hostile_env_entry(*ep, strlen(*ep))) {
            return 0;
        }
    }
    return 1;
}

static inline int vs_mac_is_traced_sysctl(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc kp;
    memset(&kp, 0, sizeof(kp));
    size_t sz = sizeof(kp);
    if (sysctl(mib, 4U, &kp, &sz, NULL, 0U) != 0) {
        return 1; /* fail closed */
    }
    return ((kp.kp_proc.p_flag & P_TRACED) != 0) ? 1 : 0;
}

static inline void vs_mac_early_lockdown(void) {
    if (vs_mac_init_ran != 0U) return;
    vs_mac_init_ran = 1U;

    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U) {
        if (!vs_mac_scan_environ()) {
            _exit(4);
        }
        vs_mac_preinit_env_ok = VS_TOK_ANTI_PRELOAD;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        if (vs_mac_is_traced_sysctl()) {
            _exit(4);
        }
        /* Prevent future lldb/Frida/DTrace ptrace attachment via XNU PT_DENY_ATTACH. */
        (void)ptrace(PT_DENY_ATTACH, 0, 0, 0);
    }
}

__attribute__((constructor))
static void vs_mac_ctor_lockdown(void) {
    vs_mac_early_lockdown();
}

static inline uint64_t vs_mac_now_ns(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_UPTIME_RAW
    if (clock_gettime(CLOCK_UPTIME_RAW, &ts) != 0) return 0ULL;
#else
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
#endif
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#ifndef LC_DYLD_CHAINED_FIXUPS
#define LC_DYLD_CHAINED_FIXUPS 0x80000034U
#endif
#ifndef LC_DYLD_INFO_ONLY
#define LC_DYLD_INFO_ONLY 0x80000022U
#endif

/*
 * Measure live Mach-O 64-bit `__TEXT` code/stubs/init (`__text`, `__stubs`, `__stub_helper`,
 * `__init_offsets`) into `rx_hash`, and `__TEXT` const/cstring PLUS immutable load-command
 * integrity metadata (`LC_MAIN.entryoff`, `__RESTRICT,__restrict` flag, `LC_LOAD_DYLIB` paths,
 * and `LC_DYLD_CHAINED_FIXUPS` / `LC_DYLD_INFO_ONLY` bind tables inside `__LINKEDIT`) into `ro_hash`.
 * All measured bytes are 100% invariant under dyld ASLR slide and `codesign` updates.
 */
static inline int vs_mac_measure_macho_segments(
    const uint8_t *exclude_ptr,
    size_t exclude_len,
    int compute_ro,
    uint8_t rx_hash[32],
    uint8_t ro_hash[32]
) {
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0U);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0U);
    if (!mh || mh->magic != MH_MAGIC_64) return -1;

    const uint8_t *rx_ptrs[256];
    size_t rx_lens[256];
    size_t rx_count = 0U;

    const uint8_t *ro_ptrs[256];
    size_t ro_lens[256];
    size_t ro_count = 0U;

    uintptr_t excl_start = exclude_ptr ? (uintptr_t)exclude_ptr : 0U;
    uintptr_t excl_end = (exclude_ptr && exclude_len > 0U) ? (excl_start + exclude_len) : 0U;

    uint64_t entry_off = 0ULL;
    uint8_t has_restrict = 0U;
    uint32_t dylib_count = 0U;
    const uint8_t *dylib_ptrs[64];
    size_t dylib_lens[64];

    int has_linkedit = 0;
    uint64_t le_vmaddr = 0ULL, le_fileoff = 0ULL, le_filesize = 0ULL;
    int has_fixups = 0;
    uint32_t fixups_off = 0U, fixups_sz = 0U;
    int has_dyld_info = 0;
    uint32_t bind_off = 0U, bind_sz = 0U, lazy_off = 0U, lazy_sz = 0U;

    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *lc_end = lc_ptr + mh->sizeofcmds;

    for (uint32_t i = 0U; i < mh->ncmds && lc_ptr + sizeof(struct load_command) <= lc_end; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmdsize < sizeof(struct load_command) || lc_ptr + lc->cmdsize > lc_end) return -1;

        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc_ptr;
            if (strncmp(seg->segname, "__TEXT", 16U) == 0) {
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                size_t max_secs = (lc->cmdsize - sizeof(struct segment_command_64)) / sizeof(struct section_64);
                uint32_t nsects = (seg->nsects <= max_secs) ? seg->nsects : (uint32_t)max_secs;
                for (uint32_t s = 0U; s < nsects; s++) {
                    if (secs[s].size == 0ULL || (secs[s].flags & 0xFFU) == S_ZEROFILL) continue;
                    uintptr_t s_addr = (uintptr_t)secs[s].addr + (uintptr_t)slide;
                    size_t s_len = (size_t)secs[s].size;
                    uintptr_t s_end = s_addr + s_len;
                    if (s_end < s_addr) return -1;

                    int is_rx = (strncmp(secs[s].sectname, "__text", 16U) == 0 ||
                                 strncmp(secs[s].sectname, "__stubs", 16U) == 0 ||
                                 strncmp(secs[s].sectname, "__stub_helper", 16U) == 0 ||
                                 strncmp(secs[s].sectname, "__init_offsets", 16U) == 0);
                    int is_ro = (strncmp(secs[s].sectname, "__const", 16U) == 0 ||
                                 strncmp(secs[s].sectname, "__cstring", 16U) == 0);

                    if (is_rx || (compute_ro && is_ro)) {
                        const uint8_t **ptrs = is_rx ? rx_ptrs : ro_ptrs;
                        size_t *lens = is_rx ? rx_lens : ro_lens;
                        size_t *cnt = is_rx ? &rx_count : &ro_count;

                        if (excl_end > excl_start && excl_start < s_end && excl_end > s_addr) {
                            if (excl_start > s_addr) {
                                if (*cnt >= 256U) return -1;
                                ptrs[*cnt] = (const uint8_t *)s_addr;
                                lens[*cnt] = (size_t)(excl_start - s_addr);
                                (*cnt)++;
                            }
                            if (excl_end < s_end) {
                                if (*cnt >= 256U) return -1;
                                ptrs[*cnt] = (const uint8_t *)excl_end;
                                lens[*cnt] = (size_t)(s_end - excl_end);
                                (*cnt)++;
                            }
                        } else {
                            if (*cnt >= 256U) return -1;
                            ptrs[*cnt] = (const uint8_t *)s_addr;
                            lens[*cnt] = s_len;
                            (*cnt)++;
                        }
                    }
                }
            } else if (strncmp(seg->segname, "__RESTRICT", 16U) == 0) {
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                size_t max_secs = (lc->cmdsize - sizeof(struct segment_command_64)) / sizeof(struct section_64);
                uint32_t nsects = (seg->nsects <= max_secs) ? seg->nsects : (uint32_t)max_secs;
                for (uint32_t s = 0U; s < nsects; s++) {
                    if (strncmp(secs[s].sectname, "__restrict", 16U) == 0) {
                        has_restrict = 1U;
                    }
                }
            } else if (strncmp(seg->segname, "__LINKEDIT", 16U) == 0) {
                has_linkedit = 1;
                le_vmaddr = seg->vmaddr;
                le_fileoff = seg->fileoff;
                le_filesize = seg->filesize;
            }
        } else if (lc->cmd == LC_MAIN && lc->cmdsize >= 24U) {
            memcpy(&entry_off, lc_ptr + 8U, 8U);
        } else if (lc->cmd == LC_LOAD_DYLIB && lc->cmdsize >= 24U) {
            uint32_t name_off = 0U;
            memcpy(&name_off, lc_ptr + 8U, 4U);
            if (name_off >= 24U && name_off < lc->cmdsize && dylib_count < 64U) {
                const uint8_t *ns = lc_ptr + name_off;
                size_t max_l = lc->cmdsize - name_off;
                size_t l = 0U;
                while (l < max_l && ns[l] != 0U) l++;
                dylib_ptrs[dylib_count] = ns;
                dylib_lens[dylib_count] = l;
                dylib_count++;
            }
        } else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS && lc->cmdsize >= 16U) {
            memcpy(&fixups_off, lc_ptr + 8U, 4U);
            memcpy(&fixups_sz, lc_ptr + 12U, 4U);
            has_fixups = 1;
        } else if (lc->cmd == LC_DYLD_INFO_ONLY && lc->cmdsize >= 48U) {
            memcpy(&bind_off, lc_ptr + 16U, 4U);
            memcpy(&bind_sz, lc_ptr + 20U, 4U);
            memcpy(&lazy_off, lc_ptr + 32U, 4U);
            memcpy(&lazy_sz, lc_ptr + 36U, 4U);
            has_dyld_info = 1;
        }
        lc_ptr += lc->cmdsize;
    }

    if (rx_count == 0U) return -1;
    if (vs_sha256_iovec(rx_ptrs, rx_lens, rx_count, rx_hash) != 0) return -1;

    if (compute_ro) {
        uint8_t lc_meta[16];
        memset(lc_meta, 0, sizeof(lc_meta));
        vs_put_u64_le(lc_meta + 0U, entry_off);
        lc_meta[8] = has_restrict;
        vs_put_u32_le(lc_meta + 12U, dylib_count);

        static const uint8_t nul_sep = 0U;
        if (ro_count >= 256U) return -1;
        ro_ptrs[ro_count] = lc_meta;
        ro_lens[ro_count] = sizeof(lc_meta);
        ro_count++;

        for (uint32_t d = 0U; d < dylib_count; d++) {
            if (ro_count + 2U > 256U) return -1;
            ro_ptrs[ro_count] = dylib_ptrs[d];
            ro_lens[ro_count] = dylib_lens[d];
            ro_count++;
            ro_ptrs[ro_count] = &nul_sep;
            ro_lens[ro_count] = 1U;
            ro_count++;
        }

        if (has_linkedit && has_fixups && fixups_sz > 0U &&
            (uint64_t)fixups_off >= le_fileoff &&
            (uint64_t)fixups_off + (uint64_t)fixups_sz <= le_fileoff + le_filesize) {
            if (ro_count >= 256U) return -1;
            uintptr_t f_addr = (uintptr_t)le_vmaddr + (uintptr_t)slide + (size_t)((uint64_t)fixups_off - le_fileoff);
            ro_ptrs[ro_count] = (const uint8_t *)f_addr;
            ro_lens[ro_count] = (size_t)fixups_sz;
            ro_count++;
        } else if (has_linkedit && has_dyld_info) {
            if (bind_sz > 0U && (uint64_t)bind_off >= le_fileoff &&
                (uint64_t)bind_off + (uint64_t)bind_sz <= le_fileoff + le_filesize) {
                if (ro_count >= 256U) return -1;
                uintptr_t b_addr = (uintptr_t)le_vmaddr + (uintptr_t)slide + (size_t)((uint64_t)bind_off - le_fileoff);
                ro_ptrs[ro_count] = (const uint8_t *)b_addr;
                ro_lens[ro_count] = (size_t)bind_sz;
                ro_count++;
            }
            if (lazy_sz > 0U && (uint64_t)lazy_off >= le_fileoff &&
                (uint64_t)lazy_off + (uint64_t)lazy_sz <= le_fileoff + le_filesize) {
                if (ro_count >= 256U) return -1;
                uintptr_t l_addr = (uintptr_t)le_vmaddr + (uintptr_t)slide + (size_t)((uint64_t)lazy_off - le_fileoff);
                ro_ptrs[ro_count] = (const uint8_t *)l_addr;
                ro_lens[ro_count] = (size_t)lazy_sz;
                ro_count++;
            }
        }

        if (ro_count == 0U) return -1;
        if (vs_sha256_iovec(ro_ptrs, ro_lens, ro_count, ro_hash) != 0) return -1;
    } else {
        memset(ro_hash, 0, 32U);
    }
    return 0;
}

static inline int vs_mac_ptr_in_own_text(uintptr_t ptr) {
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0U);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0U);
    if (!mh || mh->magic != MH_MAGIC_64) return 0;

    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *lc_end = lc_ptr + mh->sizeofcmds;
    for (uint32_t i = 0U; i < mh->ncmds && lc_ptr + sizeof(struct load_command) <= lc_end; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmdsize < sizeof(struct load_command) || lc_ptr + lc->cmdsize > lc_end) return 0;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc_ptr;
            if (strncmp(seg->segname, "__TEXT", 16U) == 0) {
                uintptr_t lo = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
                uintptr_t hi = lo + (uintptr_t)seg->vmsize;
                if (ptr >= lo && ptr < hi) return 1;
            }
        }
        lc_ptr += lc->cmdsize;
    }
    return 0;
}

static inline uint32_t vs_mac_guard_anti_preload(const uintptr_t *fn_ptrs, size_t fn_count) {
    if (vs_mac_preinit_env_ok != VS_TOK_ANTI_PRELOAD) return 0U;
    if (!vs_mac_scan_environ()) return 0U;
    for (size_t i = 0U; i < fn_count; i++) {
        if (!vs_mac_ptr_in_own_text(fn_ptrs[i])) return 0U;
    }

    uint32_t img_cnt = _dyld_image_count();
    if (img_cnt == 0U) return 0U;
    for (uint32_t i = 1U; i < img_cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) return 0U;
        size_t nlen = strlen(name);
        if (strstr(name, "/..") != NULL || strstr(name, "//") != NULL) return 0U;
        int trusted =
            (nlen > 9U && memcmp(name, "/usr/lib/", 9U) == 0) ||
            (nlen > 16U && memcmp(name, "/System/Library/", 16U) == 0) ||
            (nlen > 25U && memcmp(name, "/System/Cryptexes/OS/usr/", 25U) == 0) ||
            (nlen > 36U && memcmp(name, "/System/Cryptexes/OS/System/Library/", 36U) == 0) ||
            (nlen > 37U && memcmp(name, "/System/Volumes/Preboot/Cryptexes/OS/", 37U) == 0);
        if (!trusted) {
            return 0U;
        }
    }
    return VS_TOK_ANTI_PRELOAD;
}

static inline uint32_t vs_mac_guard_anti_debug(uint32_t pass_token) {
    if (vs_mac_is_traced_sysctl()) return 0U;

    /* Reject foreign Mach breakpoint exception ports on task AND current thread (fail closed + deallocate ports). */
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    kern_return_t kr = task_get_exception_ports(
        mach_task_self(),
        EXC_MASK_BREAKPOINT,
        masks,
        &count,
        ports,
        behaviors,
        flavors
    );
    if (kr != KERN_SUCCESS) return 0U;
    int has_port = 0;
    for (mach_msg_type_number_t i = 0U; i < count; i++) {
        if (MACH_PORT_VALID(ports[i])) {
            has_port = 1;
            (void)mach_port_deallocate(mach_task_self(), ports[i]);
        }
    }
    if (has_port) return 0U;

    mach_port_t self_thr = mach_thread_self();
    count = EXC_TYPES_COUNT;
    kr = thread_get_exception_ports(
        self_thr,
        EXC_MASK_BREAKPOINT,
        masks,
        &count,
        ports,
        behaviors,
        flavors
    );
    (void)mach_port_deallocate(mach_task_self(), self_thr);
    if (kr != KERN_SUCCESS) return 0U;
    for (mach_msg_type_number_t i = 0U; i < count; i++) {
        if (MACH_PORT_VALID(ports[i])) {
            has_port = 1;
            (void)mach_port_deallocate(mach_task_self(), ports[i]);
        }
    }
    if (has_port) return 0U;
    return pass_token;
}

/*
 * Must run BEFORE allocating our own Apple Silicon `MAP_JIT` kernel page so our W^X JIT mapping
 * is never flagged. Uses `mach_vm_region_recurse` so nested dyld shared cache submaps (`is_submap`)
 * are traversed cleanly to their leaf regions without false positives on the submap container's RWX union.
 */
static inline uint32_t vs_mac_guard_anti_instrumentation(void) {
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    natural_t depth = 0U;
    vm_region_submap_short_info_data_64_t info;
    mach_msg_type_number_t info_cnt = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    size_t iters = 0U;
    size_t seen_leaf = 0U;
    int completed = 0;

    while (iters < 32768U) {
        iters++;
        info_cnt = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(
            mach_task_self(),
            &addr,
            &size,
            &depth,
            (vm_region_recurse_info_t)&info,
            &info_cnt
        );
        if (kr == KERN_INVALID_ADDRESS) {
            completed = 1;
            break;
        }
        if (kr != KERN_SUCCESS) {
            return 0U;
        }
        if (info.is_submap != 0U) {
            if (depth >= 16U) {
                return 0U;
            }
            depth++;
            continue;
        }
        seen_leaf++;
        if ((info.protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
            return 0U;
        }
        if (size == 0 || addr + size <= addr) {
            return 0U;
        }
        addr += size;
    }
    if (!completed || seen_leaf == 0U) return 0U;

    char s_frida[16], s_gum[16], s_sub[16], s_cyc[16], s_subst[16];
    VS_DECODE_STR(s_frida, INST_FRIDA);
    VS_DECODE_STR(s_gum, INST_GUMJS);
    VS_DECODE_STR(s_sub, MAC_INST_SUBSTRATE);
    VS_DECODE_STR(s_cyc, MAC_INST_CYCRIPT);
    VS_DECODE_STR(s_subst, MAC_INST_SUBSTITUTE);

    int detected = 0;
    uint32_t img_cnt = _dyld_image_count();
    for (uint32_t i = 1U; i < img_cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        size_t nlen = strlen(name);
        if (vs_mem_contains_ci(name, nlen, s_frida, VS_S_INST_FRIDA_LEN) ||
            vs_mem_contains_ci(name, nlen, s_gum, VS_S_INST_GUMJS_LEN) ||
            vs_mem_contains_ci(name, nlen, s_sub, VS_S_MAC_INST_SUBSTRATE_LEN) ||
            vs_mem_contains_ci(name, nlen, s_cyc, VS_S_MAC_INST_CYCRIPT_LEN) ||
            vs_mem_contains_ci(name, nlen, s_subst, VS_S_MAC_INST_SUBSTITUTE_LEN)) {
            detected = 1;
            break;
        }
    }

    vs_secure_zero(s_frida, sizeof(s_frida));
    vs_secure_zero(s_gum, sizeof(s_gum));
    vs_secure_zero(s_sub, sizeof(s_sub));
    vs_secure_zero(s_cyc, sizeof(s_cyc));
    vs_secure_zero(s_subst, sizeof(s_subst));
    return detected ? 0U : VS_TOK_ANTI_INSTRUMENT;
}

static inline int vs_mac_read_line_unbuffered(int fd, char *out, size_t max_len) {
    if (!out || max_len < 2U || max_len > (size_t)INT_MAX) return -1;
    size_t n = 0U;
    int got_any = 0;
    int saw_cr = 0;
    int saw_newline = 0;
    size_t total_read = 0U;
    size_t read_limit = max_len + 1U;

    while (total_read < read_limit) {
        char ch = 0;
        ssize_t r = read(fd, &ch, 1U);
        if (r < 0) {
            if (errno == EINTR) continue;
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (r == 0) break;
        got_any = 1;
        total_read++;
        if (ch == '\0') {
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\n') {
            saw_newline = 1;
            break;
        }
        if (saw_cr) {
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\r') {
            saw_cr = 1;
            continue;
        }
        if (n >= max_len - 1U) {
            vs_secure_zero(out, max_len);
            return -1;
        }
        out[n++] = ch;
    }
    if (!got_any || (saw_cr && !saw_newline) || (!saw_newline && total_read >= read_limit)) {
        vs_secure_zero(out, max_len);
        return -1;
    }
    out[n] = '\0';
    return (int)n;
}

static inline int vs_mac_write_all_fd(int fd, const char *buf, size_t len) {
    size_t done = 0U;
    while (done < len) {
        ssize_t w = write(fd, buf + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        done += (size_t)w;
    }
    return 0;
}

static inline size_t vs_fmt_i32(char *dst, size_t cap, int val) {
    if (!dst || cap == 0U) return 0U;
    char rev[16];
    size_t rlen = 0U;
    uint32_t mag;
    size_t pos = 0U;
    if (val < 0) {
        if (pos >= cap) return 0U;
        dst[pos++] = '-';
        mag = (uint32_t)(-(int64_t)val);
    } else {
        mag = (uint32_t)val;
    }
    do {
        rev[rlen++] = (char)('0' + (mag % 10U));
        mag /= 10U;
    } while (mag > 0U && rlen < sizeof(rev));
    while (rlen > 0U && pos < cap) {
        dst[pos++] = rev[--rlen];
    }
    return pos;
}

static inline void vs_append_bytes(char *dst, size_t cap, size_t *pos, const char *src, size_t n) {
    if (!dst || !pos || *pos >= cap) return;
    size_t avail = cap - *pos;
    size_t take = (n < avail) ? n : avail;
    if (take > 0U) {
        memcpy(dst + *pos, src, take);
        *pos += take;
    }
}

static inline void vs_compute_guard_digest_hex(
    uint32_t policy_flags,
    uint32_t tok_preload,
    uint32_t tok_dbg_pre,
    uint32_t tok_inst,
    uint32_t tok_rodata,
    uint32_t tok_enc_text,
    uint32_t tok_stdin,
    uint32_t tok_dbg_post,
    char out_hex[65]
) {
    uint8_t msg[32];
    vs_put_u32_le(msg + 0U,  policy_flags);
    vs_put_u32_le(msg + 4U,  tok_preload);
    vs_put_u32_le(msg + 8U,  tok_dbg_pre);
    vs_put_u32_le(msg + 12U, tok_inst);
    vs_put_u32_le(msg + 16U, tok_rodata);
    vs_put_u32_le(msg + 20U, tok_enc_text);
    vs_put_u32_le(msg + 24U, tok_stdin);
    vs_put_u32_le(msg + 28U, tok_dbg_post);

    uint8_t digest[32];
    vs_sha256(msg, sizeof(msg), digest);
    vs_hex_encode(digest, 32U, out_hex);
    vs_secure_zero(msg, sizeof(msg));
    vs_secure_zero(digest, sizeof(digest));
}

#endif /* __APPLE__ */
#endif /* VIBESLAYER_MACOS_GUARDS_H */
