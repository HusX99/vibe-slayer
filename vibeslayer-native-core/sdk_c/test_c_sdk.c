#if !defined(_WIN32)
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vibeslayer.h"

static void local_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0U) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0U;
}

static int local_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int local_hex_decode(const char *hex, uint8_t *out, size_t max_out) {
    if (!hex || !out) return -1;
    size_t n = strlen(hex);
    if ((n & 1U) != 0U) return -1;
    size_t bytes = n / 2U;
    if (bytes > max_out) return -1;
    for (size_t i = 0U; i < bytes; i++) {
        int hi = local_hex_nibble(hex[i * 2U]);
        int lo = local_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)bytes;
}

static int run_self_test(void) {
    (void)vs_harden_process();

    uint8_t mk[32];
    for (size_t i = 0; i < 32U; i++) mk[i] = (uint8_t)(i * 3U + 1U);
    uint8_t out[256];

    if (vs_unseal_vspk2(NULL, "d", "c", mk, 32U, out, sizeof(out)) != VS_ERR_AUTH) return 1;
    if (vs_unseal_vspk2_for_asset(mk, "d", NULL, "c", mk, 32U, out, sizeof(out)) != VS_ERR_AUTH) return 1;
    if (vs_unseal_vspk3(mk, "d", "a", "c", mk, 32U, out, sizeof(out)) != VS_ERR_AUTH) return 1;
    if (vs_unseal_vspk3_v2_chacha20_file(NULL, "d", "a", "c", "in", "out") != VS_ERR_AUTH) return 1;

    /* Verify ring-backed SHA-256 & HKDF primitives through C ABI */
    uint8_t d1[32], d2[32], hk[32];
    const uint8_t *parts[2] = { (const uint8_t *)"vibe-", (const uint8_t *)"slayer" };
    const size_t lens[2] = { 5U, 6U };
    if (vs_sha256((const uint8_t *)"vibe-slayer", 11U, d1) != 0) return 1;
    if (vs_sha256_iovec(parts, lens, 2U, d2) != 0) return 1;
    if (memcmp(d1, d2, 32U) != 0) return 1;
    if (vs_hkdf_sha256_32(mk, 32U, d1, 32U, (const uint8_t *)"ctx", 3U, hk) != 0) return 1;
    local_secure_zero(hk, sizeof(hk));

#if !defined(_WIN32)
    const char *msg = "C99_SDK_SELF_TEST_VSPK3_V2_STREAM_OK";
    char dir_tpl[] = "/tmp/vs_c_sdk_XXXXXX";
    if (!mkdtemp(dir_tpl)) return 1;

    char plain_path[256], sealed_path[256], out_path[256];
    if (snprintf(plain_path, sizeof(plain_path), "%s/plain.bin", dir_tpl) <= 0 ||
        snprintf(sealed_path, sizeof(sealed_path), "%s/sealed.vsp3", dir_tpl) <= 0 ||
        snprintf(out_path, sizeof(out_path), "%s/out.bin", dir_tpl) <= 0) {
        rmdir(dir_tpl);
        return 1;
    }
    FILE *pf = fopen(plain_path, "wb");
    if (!pf) {
        rmdir(dir_tpl);
        return 1;
    }
    if (fwrite(msg, 1U, strlen(msg), pf) != strlen(msg)) {
        fclose(pf);
        unlink(plain_path);
        rmdir(dir_tpl);
        return 1;
    }
    fclose(pf);

    int64_t sealed_len = vs_seal_vspk3_v2_file(
        mk, VS_ALG_CHACHA20_POLY1305, "sdk-c", "self-check", "local", plain_path, sealed_path
    );
    unlink(plain_path);
    if (sealed_len <= (int64_t)strlen(msg)) {
        unlink(sealed_path);
        rmdir(dir_tpl);
        return 1;
    }

    int64_t n = vs_unseal_vspk3_v2_chacha20_file(mk, "sdk-c", "self-check", "local", sealed_path, out_path);
    if (n != (int64_t)strlen(msg)) {
        unlink(sealed_path);
        unlink(out_path);
        rmdir(dir_tpl);
        return 1;
    }
    FILE *rf = fopen(out_path, "rb");
    if (!rf) {
        unlink(sealed_path);
        unlink(out_path);
        rmdir(dir_tpl);
        return 1;
    }
    memset(out, 0, sizeof(out));
    size_t rd = fread(out, 1U, sizeof(out) - 1U, rf);
    fclose(rf);
    unlink(out_path);
    if (rd != strlen(msg) || memcmp(out, msg, rd) != 0) {
        unlink(sealed_path);
        rmdir(dir_tpl);
        return 1;
    }

    /* 1-bit tamper must fail closed with VS_ERR_AUTH and leave no output file */
    FILE *sf = fopen(sealed_path, "r+b");
    if (!sf) {
        unlink(sealed_path);
        rmdir(dir_tpl);
        return 1;
    }
    if (fseek(sf, -1L, SEEK_END) != 0) {
        fclose(sf);
        unlink(sealed_path);
        rmdir(dir_tpl);
        return 1;
    }
    int last_b = fgetc(sf);
    if (last_b == EOF || fseek(sf, -1L, SEEK_END) != 0) {
        fclose(sf);
        unlink(sealed_path);
        rmdir(dir_tpl);
        return 1;
    }
    fputc((last_b ^ 0x01) & 0xFF, sf);
    fclose(sf);

    if (vs_unseal_vspk3_v2_chacha20_file(mk, "sdk-c", "self-check", "local", sealed_path, out_path) != VS_ERR_AUTH) {
        unlink(sealed_path);
        unlink(out_path);
        rmdir(dir_tpl);
        return 1;
    }
    if (access(out_path, F_OK) == 0) {
        unlink(sealed_path);
        unlink(out_path);
        rmdir(dir_tpl);
        return 1;
    }
    unlink(sealed_path);
    rmdir(dir_tpl);
#endif

    printf("[ok] test_c_sdk self-test passed\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "--self-test") == 0)) {
        return run_self_test();
    }

    int mode = 0; /* 0 = vspk2, 1 = vspk3 v1, 2 = vspk3 v2 stream file */
    int arg_off = 0;
    if (argc == 8 && strcmp(argv[1], "--vspk3-v2") == 0) {
        mode = 2;
        arg_off = 1;
    } else if (argc == 7 && strcmp(argv[1], "--vspk3") == 0) {
        mode = 1;
        arg_off = 1;
    } else if (argc != 6) {
        fprintf(stderr, "Usage:\n"
                        "  test_c_sdk [--self-test]\n"
                        "  test_c_sdk <masterKeyHex> <domain> <assetId> <context> <vspk2Path>\n"
                        "  test_c_sdk --vspk3 <masterKeyHex> <domain> <assetId> <context> <vspk3Path>\n"
                        "  test_c_sdk --vspk3-v2 <masterKeyHex> <domain> <assetId> <context> <inPath> <outPath>\n");
        return 1;
    }
    vs_harden_process();

    uint8_t mk[32];
    if (local_hex_decode(argv[1 + arg_off], mk, 32) != 32) {
        local_secure_zero(mk, sizeof(mk));
        return 1;
    }

    if (mode == 2) {
        int64_t plain_len = vs_unseal_vspk3_v2_chacha20_file(
            mk,
            argv[2 + arg_off],
            argv[3 + arg_off],
            argv[4 + arg_off],
            argv[5 + arg_off],
            argv[6 + arg_off]
        );
        local_secure_zero(mk, sizeof(mk));
        if (plain_len < 0) {
            return 2;
        }
        printf("%lld\n", (long long)plain_len);
        return 0;
    }

    FILE *f = fopen(argv[5 + arg_off], "rb");
    if (!f) {
        local_secure_zero(mk, sizeof(mk));
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) {
        fclose(f);
        local_secure_zero(mk, sizeof(mk));
        return 1;
    }
    uint8_t *blob = (uint8_t *)malloc((size_t)sz);
    uint8_t *plain = (uint8_t *)malloc((size_t)sz + 64U);
    if (!blob || !plain) {
        free(blob);
        free(plain);
        fclose(f);
        local_secure_zero(mk, sizeof(mk));
        return 1;
    }
    if (fread(blob, 1, (size_t)sz, f) != (size_t)sz) {
        free(blob);
        free(plain);
        fclose(f);
        local_secure_zero(mk, sizeof(mk));
        return 1;
    }
    fclose(f);

    int n = (mode == 1)
        ? vs_unseal_vspk3(mk, argv[2 + arg_off], argv[3 + arg_off], argv[4 + arg_off], blob, (size_t)sz, plain, (size_t)sz + 64U)
        : vs_unseal_vspk2_for_asset(mk, argv[2 + arg_off], argv[3 + arg_off], argv[4 + arg_off], blob, (size_t)sz, plain, (size_t)sz + 64U);
    local_secure_zero(mk, sizeof(mk));
    free(blob);
    if (n < 0) {
        local_secure_zero(plain, (size_t)sz + 64U);
        free(plain);
        return 2;
    }
    fwrite(plain, 1, (size_t)n, stdout);
    local_secure_zero(plain, (size_t)sz + 64U);
    free(plain);
    return 0;
}
