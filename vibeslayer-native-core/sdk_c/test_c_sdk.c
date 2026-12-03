#if !defined(_WIN32)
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
#include "../../vibeslayer-suite/native_src/vs_crypto_core.h"

static void seal_vspk3_v2_single_chunk_for_test(
    const uint8_t master_key[32],
    const char *domain,
    const char *asset_id,
    const char *context,
    const uint8_t *plain,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len
) {
    uint8_t salt[32];
    for (size_t i = 0; i < 32U; i++) salt[i] = (uint8_t)(0xA5U ^ (uint8_t)(i * 7U));

    size_t dlen = strlen(domain), alen = strlen(asset_id), clen = strlen(context);
    uint8_t info[256];
    size_t p = 0U;
    memcpy(info + p, "VSPK3_V2_STREAM", 15U); p += 15U;
    vs_store32_le(info + p, (uint32_t)dlen); p += 4U;
    memcpy(info + p, domain, dlen); p += dlen;
    vs_store32_le(info + p, (uint32_t)alen); p += 4U;
    memcpy(info + p, asset_id, alen); p += alen;
    vs_store32_le(info + p, (uint32_t)clen); p += 4U;
    memcpy(info + p, context, clen); p += clen;
    size_t info_len = p;

    const char *alg = "|CHACHA20P1305";
    size_t alg_len = 14U;
    uint8_t sub_info[320];
    memcpy(sub_info, info, info_len);
    memcpy(sub_info + info_len, alg, alg_len);
    memcpy(sub_info + info_len + alg_len, "|ENC", 4U);
    uint8_t enc_key[32], cmt_key[32], hdr_cmt[32];
    vs_hkdf_sha256_32(master_key, 32U, salt, 32U, sub_info, info_len + alg_len + 4U, enc_key);
    memcpy(sub_info + info_len + alg_len, "|CMT", 4U);
    vs_hkdf_sha256_32(master_key, 32U, salt, 32U, sub_info, info_len + alg_len + 4U, cmt_key);

    uint8_t hdr_msg[384];
    p = 0U;
    memcpy(hdr_msg + p, "VSPK3_V2_HDR|", 13U); p += 13U;
    memcpy(hdr_msg + p, salt, 32U); p += 32U;
    memcpy(hdr_msg + p, alg, alg_len); p += alg_len;
    memcpy(hdr_msg + p, info, info_len); p += info_len;
    vs_hmac_sha256(cmt_key, 32U, hdr_msg, p, hdr_cmt);

    uint8_t padded[1024];
    memset(padded, 0, sizeof(padded));
    vs_store32_le(padded, (uint32_t)plain_len);
    memcpy(padded + 4U, plain, plain_len);

    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    nonce[3] = 1U; /* is_final = 1, chunk_index = 0 */

    uint8_t aad[384];
    p = 0U;
    memcpy(aad + p, salt, 32U); p += 32U;
    memcpy(aad + p, hdr_cmt, 32U); p += 32U;
    memset(aad + p, 0, 8U); p += 8U; /* chunk_index BE = 0 */
    aad[p++] = 1U;
    memcpy(aad + p, info, info_len); p += info_len;
    size_t aad_len = p;

    uint8_t ct[1024];
    vs_chacha20_xor(enc_key, 1U, nonce, padded, ct, sizeof(padded));

    uint8_t otk[64];
    vs_chacha20_block(enc_key, 0U, nonce, otk);
    vs_poly1305_state pst;
    vs_poly1305_init(&pst, otk);
    vs_poly1305_feed_padded(&pst, aad, aad_len);
    vs_poly1305_feed_padded(&pst, ct, sizeof(ct));
    uint8_t lens[16];
    vs_core_store64_le(lens + 0, (uint64_t)aad_len);
    vs_core_store64_le(lens + 8, (uint64_t)sizeof(ct));
    vs_poly1305_blocks(&pst, lens, 16U, 1U);
    uint8_t tag[16];
    vs_poly1305_finish(&pst, tag);

    uint8_t ctx_msg[512];
    p = 0U;
    memcpy(ctx_msg + p, "VSPK3_V2_CTX|", 13U); p += 13U;
    memcpy(ctx_msg + p, salt, 32U); p += 32U;
    memcpy(ctx_msg + p, nonce, 12U); p += 12U;
    memset(ctx_msg + p, 0, 8U); p += 8U;
    ctx_msg[p++] = 1U;
    memcpy(ctx_msg + p, info, info_len); p += info_len;
    memcpy(ctx_msg + p, tag, 16U); p += 16U;
    uint8_t ctx_cmt[32];
    vs_hmac_sha256(cmt_key, 32U, ctx_msg, p, ctx_cmt);

    p = 0U;
    memcpy(out_blob + p, salt, 32U); p += 32U;
    memcpy(out_blob + p, hdr_cmt, 32U); p += 32U;
    memcpy(out_blob + p, ct, sizeof(ct)); p += sizeof(ct);
    memcpy(out_blob + p, tag, 16U); p += 16U;
    memcpy(out_blob + p, ctx_cmt, 32U); p += 32U;
    *out_blob_len = p;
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

#if !defined(_WIN32)
    const char *msg = "C99_SDK_SELF_TEST_VSPK3_V2_STREAM_OK";
    uint8_t sealed[1200];
    size_t sealed_len = 0U;
    seal_vspk3_v2_single_chunk_for_test(
        mk, "sdk-c", "self-check", "local",
        (const uint8_t *)msg, strlen(msg),
        sealed, &sealed_len
    );

    char in_tpl[] = "/tmp/vs_c_sdk_in_XXXXXX";
    char out_tpl[] = "/tmp/vs_c_sdk_out_XXXXXX";
    int in_fd = mkstemp(in_tpl);
    int out_fd = mkstemp(out_tpl);
    if (in_fd < 0 || out_fd < 0) {
        if (in_fd >= 0) { close(in_fd); unlink(in_tpl); }
        if (out_fd >= 0) { close(out_fd); unlink(out_tpl); }
        return 1;
    }
    close(out_fd);
    unlink(out_tpl);

    if (write(in_fd, sealed, sealed_len) != (ssize_t)sealed_len) {
        close(in_fd);
        unlink(in_tpl);
        return 1;
    }
    close(in_fd);

    int64_t n = vs_unseal_vspk3_v2_chacha20_file(mk, "sdk-c", "self-check", "local", in_tpl, out_tpl);
    if (n != (int64_t)strlen(msg)) {
        unlink(in_tpl);
        unlink(out_tpl);
        return 1;
    }
    FILE *rf = fopen(out_tpl, "rb");
    if (!rf) {
        unlink(in_tpl);
        unlink(out_tpl);
        return 1;
    }
    memset(out, 0, sizeof(out));
    size_t rd = fread(out, 1U, sizeof(out) - 1U, rf);
    fclose(rf);
    unlink(out_tpl);
    if (rd != strlen(msg) || memcmp(out, msg, rd) != 0) {
        unlink(in_tpl);
        return 1;
    }

    /* 1-bit tamper must fail closed with VS_ERR_AUTH and leave no output file */
    sealed[sealed_len - 1U] ^= 0x01U;
    FILE *wf = fopen(in_tpl, "wb");
    if (!wf) {
        unlink(in_tpl);
        return 1;
    }
    (void)fwrite(sealed, 1U, sealed_len, wf);
    fclose(wf);

    if (vs_unseal_vspk3_v2_chacha20_file(mk, "sdk-c", "self-check", "local", in_tpl, out_tpl) != VS_ERR_AUTH) {
        unlink(in_tpl);
        unlink(out_tpl);
        return 1;
    }
    if (access(out_tpl, F_OK) == 0) {
        unlink(in_tpl);
        unlink(out_tpl);
        return 1;
    }
    unlink(in_tpl);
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
    if (vs_hex_decode(argv[1 + arg_off], mk, 32) != 32) {
        vs_secure_zero(mk, sizeof(mk));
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
        vs_secure_zero(mk, sizeof(mk));
        if (plain_len < 0) {
            return 2;
        }
        printf("%lld\n", (long long)plain_len);
        return 0;
    }

    FILE *f = fopen(argv[5 + arg_off], "rb");
    if (!f) {
        vs_secure_zero(mk, sizeof(mk));
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) {
        fclose(f);
        vs_secure_zero(mk, sizeof(mk));
        return 1;
    }

    uint8_t *in_buf = (uint8_t *)malloc((size_t)sz);
    uint8_t *out_buf = (uint8_t *)malloc((size_t)sz);
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        fclose(f);
        vs_secure_zero(mk, sizeof(mk));
        return 1;
    }
    if (fread(in_buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(in_buf);
        free(out_buf);
        fclose(f);
        vs_secure_zero(mk, sizeof(mk));
        return 1;
    }
    fclose(f);

    int plain_len;
    if (mode == 1) {
        plain_len = vs_unseal_vspk3(
            mk, argv[2 + arg_off], argv[3 + arg_off], argv[4 + arg_off],
            in_buf, (size_t)sz, out_buf, (size_t)sz
        );
    } else {
        plain_len = vs_unseal_vspk2_for_asset(
            mk, argv[2 + arg_off], argv[3 + arg_off], argv[4 + arg_off],
            in_buf, (size_t)sz, out_buf, (size_t)sz
        );
    }
    vs_secure_zero(mk, sizeof(mk));
    if (plain_len < 0) {
        vs_secure_zero(out_buf, (size_t)sz);
        free(in_buf);
        free(out_buf);
        return 2;
    }

    if (plain_len > 0) {
        fwrite(out_buf, 1, (size_t)plain_len, stdout);
    }
    vs_secure_zero(out_buf, (size_t)sz);
    free(in_buf);
    free(out_buf);
    return 0;
}
