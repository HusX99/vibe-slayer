#ifndef VIBESLAYER_UTIL_H
#define VIBESLAYER_UTIL_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Non-cryptographic C99 utility helpers (constant-time zeroization + hex codec).
 * All cryptographic primitives are delegated to Rust `crates/vs-ffi` (`ring`) via `vibeslayer.h`.
 */

static inline void vs_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0U) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

/* Branchless constant-time ASCII hex nibble decoder; returns 0..15 or -1. */
static inline int vs_hex_nibble(char c) {
    uint32_t u = (uint32_t)(unsigned char)c;
    uint32_t is_dec = (((uint32_t)'0' - 1U - u) & (u - (uint32_t)'9' - 1U)) >> 31;
    uint32_t is_lo  = (((uint32_t)'a' - 1U - u) & (u - (uint32_t)'f' - 1U)) >> 31;
    uint32_t is_hi  = (((uint32_t)'A' - 1U - u) & (u - (uint32_t)'F' - 1U)) >> 31;
    uint32_t val =
        ((u - (uint32_t)'0') & (0U - is_dec)) |
        ((u - (uint32_t)'a' + 10U) & (0U - is_lo)) |
        ((u - (uint32_t)'A' + 10U) & (0U - is_hi));
    uint32_t valid = is_dec | is_lo | is_hi;
    return (int)val - (int)(1U - valid);
}

static inline int vs_hex_decode(const char *hex, uint8_t *out, size_t max_out) {
    if (!hex || !out) return -1;
    size_t n = strlen(hex);
    if ((n & 1U) != 0U) return -1;
    size_t bytes = n / 2U;
    if (bytes > max_out || bytes > (size_t)INT_MAX) return -1;
    for (size_t i = 0U; i < bytes; i++) {
        int hi = vs_hex_nibble(hex[i * 2U]);
        int lo = vs_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            vs_secure_zero(out, i);
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)bytes;
}

static inline void vs_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char HEX[] = "0123456789abcdef";
    if (!out || (!in && len > 0U)) return;
    for (size_t i = 0U; i < len; i++) {
        out[i * 2U] = HEX[(in[i] >> 4) & 0x0FU];
        out[i * 2U + 1U] = HEX[in[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
}

#endif
