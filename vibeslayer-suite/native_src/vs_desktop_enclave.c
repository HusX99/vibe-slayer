#ifdef __linux__
#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif
#endif
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vs_util.h"
#include "vibeslayer.h"

#ifdef __linux__
__attribute__((constructor(101)))
static void vs_enclave_early_lock(void) {
    struct rlimit zero_rl = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &zero_rl);
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}
#endif

static int only_trailing_space(const char *s) {
    while (*s != '\0') {
        if (!isspace((unsigned char)*s)) {
            return 0;
        }
        s++;
    }
    return 1;
}

static void release_secret_page(uint8_t *secret_page, size_t alloc_len) {
    if (!secret_page) return;
    vs_secure_zero(secret_page, alloc_len);
#ifdef __linux__
    (void)munlock(secret_page, alloc_len);
    munmap(secret_page, alloc_len);
#else
    free(secret_page);
#endif
}

/*
 * Desktop Out-of-Process Native Enclave Sidecar (`vs_desktop_enclave` / `.exe`):
 * - Hardens itself with PR_SET_DUMPABLE=0 and MADV_DONTDUMP on Linux so Electron/Tauri
 *   renderer DevTools (Ctrl+Shift+I) and non-root ptrace/core dumps never access master rules.
 * - Accepts boot frame on line 1:
 *     <keyHex32> <nonceHex12> <tagHex16> <aadStr> <cipherHex>
 *   Unseals the enclave pricing config in protected memory, extracts `enterpriseUnitUsd`,
 *   immediately wipes and unmaps the decrypted config (including `masterSalt`), and responds
 *   to IPC requests `<op> <seats>`.
 */
int main(void) {
    /* Prevent libc stdio from holding raw hex boot keys in an un-mlock'd heap buffer. */
    setvbuf(stdin, NULL, _IONBF, 0);

    int dumpable = -1;
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) {
        dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    }
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    {
        struct rlimit zero_rl = { 0, 0 };
        (void)setrlimit(RLIMIT_CORE, &zero_rl);
    }
#endif

    char line[16384];
    if (!fgets(line, sizeof(line), stdin)) {
        vs_secure_zero(line, sizeof(line));
        return 1;
    }
    size_t boot_len = strlen(line);
    if (boot_len == 0U || (boot_len == sizeof(line) - 1U && line[boot_len - 1U] != '\n')) {
        vs_secure_zero(line, sizeof(line));
        printf("{\"ok\":false,\"code\":\"BAD_BOOT_FRAME\"}\n");
        fflush(stdout);
        return 2;
    }
    char key_hex[128], nonce_hex[64], tag_hex[64], aad[256], ct_hex[8192];
    int consumed = 0;
    if (sscanf(line, "%127s %63s %63s %255s %8191s%n", key_hex, nonce_hex, tag_hex, aad, ct_hex, &consumed) != 5 ||
        !only_trailing_space(line + consumed)) {
        vs_secure_zero(line, sizeof(line));
        vs_secure_zero(key_hex, sizeof(key_hex));
        vs_secure_zero(nonce_hex, sizeof(nonce_hex));
        vs_secure_zero(tag_hex, sizeof(tag_hex));
        vs_secure_zero(aad, sizeof(aad));
        vs_secure_zero(ct_hex, sizeof(ct_hex));
        printf("{\"ok\":false,\"code\":\"BAD_BOOT_FRAME\"}\n");
        fflush(stdout);
        return 2;
    }
    vs_secure_zero(line, sizeof(line));

    uint8_t key[32], nonce[12], tag[16];
    int hex_ok = (
        vs_hex_decode(key_hex, key, 32) == 32 &&
        vs_hex_decode(nonce_hex, nonce, 12) == 12 &&
        vs_hex_decode(tag_hex, tag, 16) == 16
    );
    vs_secure_zero(key_hex, sizeof(key_hex));
    vs_secure_zero(nonce_hex, sizeof(nonce_hex));
    vs_secure_zero(tag_hex, sizeof(tag_hex));
    if (!hex_ok) {
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        vs_secure_zero(ct_hex, sizeof(ct_hex));
        printf("{\"ok\":false,\"code\":\"BAD_BOOT_HEX\"}\n");
        fflush(stdout);
        return 2;
    }

    size_t ct_hex_len = strlen(ct_hex);
    size_t ct_len = ct_hex_len / 2U;
    size_t alloc_len = 4096U;
    if ((ct_hex_len & 1U) != 0 || ct_len >= alloc_len) {
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        vs_secure_zero(ct_hex, sizeof(ct_hex));
        printf("{\"ok\":false,\"code\":\"BAD_CT_BOUNDS\"}\n");
        fflush(stdout);
        return 2;
    }

    uint8_t *ct = (uint8_t *)malloc(ct_len + 1U);
    if (!ct) {
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        vs_secure_zero(ct_hex, sizeof(ct_hex));
        return 3;
    }
    if (vs_hex_decode(ct_hex, ct, ct_len) != (int)ct_len) {
        vs_secure_zero(ct, ct_len + 1U);
        free(ct);
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        vs_secure_zero(ct_hex, sizeof(ct_hex));
        printf("{\"ok\":false,\"code\":\"BAD_CT_HEX\"}\n");
        fflush(stdout);
        return 2;
    }
    vs_secure_zero(ct_hex, sizeof(ct_hex));

#ifdef __linux__
    uint8_t *secret_page = (uint8_t *)mmap(NULL, alloc_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (secret_page == MAP_FAILED) {
        vs_secure_zero(ct, ct_len + 1U);
        free(ct);
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        return 3;
    }
    (void)mlock(secret_page, alloc_len);
#ifdef MADV_DONTDUMP
    madvise(secret_page, alloc_len, MADV_DONTDUMP);
#endif
#ifdef MADV_WIPEONFORK
    madvise(secret_page, alloc_len, MADV_WIPEONFORK);
#endif
#else
    uint8_t *secret_page = (uint8_t *)malloc(alloc_len);
    if (!secret_page) {
        vs_secure_zero(ct, ct_len + 1U);
        free(ct);
        vs_secure_zero(key, sizeof(key));
        vs_secure_zero(aad, sizeof(aad));
        return 3;
    }
#endif

    int rc = vs_chacha20_poly1305_open(
        key, nonce,
        (const uint8_t *)aad, strlen(aad),
        ct, ct_len, tag, secret_page
    );
    vs_secure_zero(key, sizeof(key));
    vs_secure_zero(aad, sizeof(aad));
    vs_secure_zero(ct, ct_len + 1U);
    free(ct);

    if (rc != 0) {
        release_secret_page(secret_page, alloc_len);
        printf("{\"ok\":false,\"code\":\"ENCLAVE_AEAD_AUTH_FAILED\"}\n");
        fflush(stdout);
        return 3;
    }
    secret_page[ct_len] = '\0';

    /* Parse positive enterpriseUnitUsd inside protected memory, then wipe & unmap immediately */
    int64_t unit_usd = 0;
    if (memchr(secret_page, '\0', ct_len) == NULL) {
        static const char k_needle[] = "\"enterpriseUnitUsd\"";
        const size_t k_needle_len = sizeof(k_needle) - 1U;
        const char *search = (const char *)secret_page;
        while ((search = strstr(search, k_needle)) != NULL) {
            if (search == (const char *)secret_page || search[-1] != '\\') {
                const char *num = search + k_needle_len;
                while (isspace((unsigned char)*num)) num++;
                if (*num == ':') {
                    num++;
                    while (isspace((unsigned char)*num)) num++;
                    errno = 0;
                    char *endptr = NULL;
                    long parsed = strtol(num, &endptr, 10);
                    if (errno == 0 && endptr != num && parsed > 0L && parsed <= 1000000000L &&
                        (*endptr == ',' || *endptr == '}' || *endptr == '\0' || isspace((unsigned char)*endptr))) {
                        unit_usd = (int64_t)parsed;
                        break;
                    }
                }
            }
            search += k_needle_len;
        }
    }
    release_secret_page(secret_page, alloc_len);
    secret_page = NULL;

    if (unit_usd <= 0) {
        printf("{\"ok\":false,\"code\":\"BAD_ENCLAVE_CONFIG\"}\n");
        fflush(stdout);
        return 3;
    }

    printf("{\"ok\":true,\"ready\":true,\"enclaveDumpable\":%d}\n", dumpable);
    fflush(stdout);

    while (fgets(line, sizeof(line), stdin)) {
        size_t ipc_len = strlen(line);
        if (ipc_len == sizeof(line) - 1U && line[ipc_len - 1U] != '\n') {
            int ch;
            while ((ch = fgetc(stdin)) != EOF && ch != '\n') {
            }
            printf("{\"ok\":false,\"code\":\"BAD_IPC_FRAME\"}\n");
            fflush(stdout);
            continue;
        }

        char op[128];
        char seats_str[32];
        int ipc_consumed = 0;
        if (sscanf(line, "%127s", op) == 1 && strcmp(op, "SHUTDOWN") == 0) {
            break;
        }

        if (sscanf(line, "%127s %31s%n", op, seats_str, &ipc_consumed) == 2 &&
            only_trailing_space(line + ipc_consumed)) {
            errno = 0;
            char *endptr = NULL;
            long seats_val = strtol(seats_str, &endptr, 10);
            if (errno != 0 || endptr == seats_str || *endptr != '\0') {
                printf("{\"ok\":false,\"code\":\"BAD_IPC_FRAME\"}\n");
            } else if (strcmp(op, "compute-license-quote") == 0 &&
                       seats_val >= 1L && seats_val <= 100000L) {
                int64_t total = (int64_t)seats_val * unit_usd;
                printf("{\"ok\":true,\"totalUsd\":%" PRId64 ",\"enclaveDumpable\":%d}\n", total, dumpable);
            } else {
                printf("{\"ok\":false,\"code\":\"UNSUPPORTED_IPC_OP\"}\n");
            }
            fflush(stdout);
        } else {
            printf("{\"ok\":false,\"code\":\"BAD_IPC_FRAME\"}\n");
            fflush(stdout);
        }
    }

    vs_secure_zero(line, sizeof(line));
    return 0;
}
