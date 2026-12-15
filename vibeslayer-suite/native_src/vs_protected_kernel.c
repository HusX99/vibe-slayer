#include <stddef.h>
#include <stdint.h>

/*
 * Default relocation-free PIC native kernel whose compiled `.text` machine code
 * is AEAD-encrypted on disk (RFC 8439 ChaCha20-Poly1305) inside `.vsblob` and
 * decrypted strictly into an `mlock` + `MADV_DONTDUMP` + `MADV_WIPEONFORK` W^X
 * memory page (`RW` -> `RX` -> execute -> `RW` -> zeroize -> `munmap`).
 */
#ifndef _WIN32
__attribute__((visibility("default")))
#endif
int vs_protected_kernel(const uint8_t *unsealed_cfg, size_t len) {
    uint32_t acc = 2166136261U;
    for (size_t i = 0U; i < len; i++) {
        acc ^= (uint32_t)unsealed_cfg[i];
        acc *= 16777619U;
    }
    return (int)(acc & 0x7fffffffU);
}
