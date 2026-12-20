#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, Cursor, Read};

use vs_crypto::{AeadAlg, SecretKey32};
use vs_vault::{
    encode_canonical_info, pack_vspk2, seal_vspk3_v1, seal_vspk3_v2, unseal_vspk2,
    unseal_vspk2_bounded, unseal_vspk3_v1, unseal_vspk3_v2, unseal_vspk3_v2_stream,
    verify_vspk3_v1_header_commitment, verify_vspk3_v2_header_commitment, VaultError,
    Vspk3V2RandomAccess, MAGIC_VSPK2, VSPK3_V1_PAD_QUANTUM, VSPK3_V1_PREFIX_LEN,
    VSPK3_V2_INTERMEDIATE_RECORD_LEN, VSPK3_V2_MAX_FINAL_RECORD_LEN, VSPK3_V2_MIN_FINAL_RECORD_LEN,
    VSPK3_V2_MIN_TWO_CHUNKS_LEN, VSPK3_V2_PREFIX_LEN,
};

/// Deterministic xorshift64* PRNG (zero external dependencies).
struct Xorshift64Star(u64);

impl Xorshift64Star {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0;
        while i < dst.len() {
            let w = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&w[..take]);
            i += take;
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }
}

/// Reader wrapper that delivers small deterministic fragments to exercise `read_up_to` framing.
struct FragmentedReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
}

impl<'a> Read for FragmentedReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(self.step.max(1))
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn fuzz_vspk2_unseal_bounded_fails_closed_on_malformed_and_mutated_inputs() {
    let mut rng = Xorshift64Star::new(0x5653_504B_3200_0001);
    let mk = SecretKey32::from_bytes([0x3Au8; 32]);
    let plain = b"vspk2-fuzz-baseline-secret-payload";
    let valid = pack_vspk2(&mk, "backend", "asset-0", "prod", plain).unwrap();

    // Baseline roundtrip & exact max_plain_len boundary
    assert_eq!(
        unseal_vspk2(&mk, "backend", Some("asset-0"), "prod", &valid).unwrap(),
        plain
    );
    assert_eq!(
        unseal_vspk2_bounded(&mk, "backend", Some("asset-0"), "prod", &valid, plain.len()).unwrap(),
        plain
    );
    assert!(matches!(
        unseal_vspk2_bounded(
            &mk,
            "backend",
            Some("asset-0"),
            "prod",
            &valid,
            plain.len() - 1
        ),
        Err(VaultError::AuthenticationFailed)
    ));

    // Zero-length & every truncated prefix fails closed
    for cut in 0..valid.len() {
        assert!(matches!(
            unseal_vspk2_bounded(
                &mk,
                "backend",
                Some("asset-0"),
                "prod",
                &valid[..cut],
                usize::MAX
            ),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    // Crafted oversized length prefixes & invalid UTF-8 / delimiter injections in VSPK2 headers
    let evil_headers: &[(u16, u16, u16, &[u8])] = &[
        (u16::MAX, u16::MAX, u16::MAX, b""),
        (129, 0, 0, &[b'a'; 129]),
        (0, 129, 0, &[b'a'; 129]),
        (0, 0, 257, &[b'a'; 257]),
        (128, 128, 256, b"short"),
        (
            4,
            4,
            4,
            &[
                0xFF, 0xFE, 0xFD, 0xFC, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h',
            ],
        ),
        (3, 3, 3, b"a\0ba\0bc\0d"),
        (3, 3, 3, b"a|ba|bc|d"),
    ];
    for &(dlen, alen, clen, tail) in evil_headers {
        let mut blob = Vec::with_capacity(40 + tail.len());
        blob.extend_from_slice(MAGIC_VSPK2);
        blob.push(1u8);
        blob.extend_from_slice(&dlen.to_le_bytes());
        blob.extend_from_slice(&alen.to_le_bytes());
        blob.extend_from_slice(&clen.to_le_bytes());
        blob.extend_from_slice(&[0x55u8; 28]); // nonce + tag
        blob.extend_from_slice(tail);
        assert!(matches!(
            unseal_vspk2_bounded(&mk, "backend", Some("asset-0"), "prod", &blob, 1024),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    // 1,200 seeded bit-flips, truncations, appends, magic-prefixed garbage, and random blobs
    for iter in 0..1_200usize {
        let candidate = match iter % 5 {
            0 => {
                let mut m = valid.clone();
                let pos = rng.next_usize(m.len());
                m[pos] ^= 1u8 << (rng.next_usize(8));
                m
            }
            1 => {
                let cut = rng.next_usize(valid.len());
                valid[..cut].to_vec()
            }
            2 => {
                let mut m = valid.clone();
                let extra = 1 + rng.next_usize(64);
                let mut pad = vec![0u8; extra];
                rng.fill_bytes(&mut pad);
                m.extend_from_slice(&pad);
                m
            }
            3 => {
                let mut m = rng.random_vec(600);
                if m.len() >= 6 {
                    m[0..5].copy_from_slice(MAGIC_VSPK2);
                    m[5] = 1;
                }
                m
            }
            _ => rng.random_vec(512),
        };
        let bound = match iter % 4 {
            0 => 0,
            1 => 8,
            2 => 256,
            _ => usize::MAX,
        };
        assert!(
            matches!(
                unseal_vspk2_bounded(&mk, "backend", Some("asset-0"), "prod", &candidate, bound),
                Err(VaultError::AuthenticationFailed)
            ),
            "vspk2 iter={iter} unexpectedly succeeded"
        );
    }
}

#[test]
fn fuzz_vspk3_v1_header_and_unseal_fail_closed() {
    let mut rng = Xorshift64Star::new(0x5653_504B_3301_0002);
    let mk = SecretKey32::from_bytes([0x7Cu8; 32]);

    // Roundtrip invariants across padding boundaries
    for &sz in &[0usize, 1, 1019, 1020, 1021, 2044] {
        let mut msg = vec![0u8; sz];
        rng.fill_bytes(&mut msg);
        let sealed = seal_vspk3_v1(&mk, "dom", "aid", "ctx", &msg).unwrap();
        let prefix: &[u8; VSPK3_V1_PREFIX_LEN] = sealed[..VSPK3_V1_PREFIX_LEN].try_into().unwrap();
        verify_vspk3_v1_header_commitment(&mk, "dom", "aid", "ctx", prefix).unwrap();
        assert_eq!(
            unseal_vspk3_v1(&mk, "dom", "aid", "ctx", &sealed).unwrap(),
            msg
        );
    }

    let valid = seal_vspk3_v1(&mk, "dom", "aid", "ctx", b"vspk3-v1-baseline").unwrap();
    assert!(matches!(
        unseal_vspk3_v1(&mk, "dom", "aid", "ctx", &[]),
        Err(VaultError::AuthenticationFailed)
    ));

    // Oversized metadata fails cleanly with InvalidMetadata
    let huge = "x".repeat(4097);
    assert!(matches!(
        encode_canonical_info(b"VSPK3_CMT4", &huge, "aid", "ctx"),
        Err(VaultError::InvalidMetadata)
    ));
    assert!(matches!(
        unseal_vspk3_v1(&mk, &huge, "aid", "ctx", &valid),
        Err(VaultError::InvalidMetadata)
    ));

    // 1,000 seeded fuzz cases for verify_vspk3_v1_header_commitment & unseal_vspk3_v1
    for iter in 0..1_000usize {
        let mut prefix = [0u8; VSPK3_V1_PREFIX_LEN];
        if iter % 2 == 0 {
            prefix.copy_from_slice(&valid[..VSPK3_V1_PREFIX_LEN]);
            let flip_pos = rng.next_usize(76); // salt (32) + nonce (12) + cmt4 (32)
            prefix[flip_pos] ^= 1u8 << rng.next_usize(8);
        } else {
            rng.fill_bytes(&mut prefix);
        }
        assert!(matches!(
            verify_vspk3_v1_header_commitment(&mk, "dom", "aid", "ctx", &prefix),
            Err(VaultError::AuthenticationFailed)
        ));

        let mutated = match iter % 5 {
            0 => {
                let mut m = valid.clone();
                let pos = rng.next_usize(m.len());
                m[pos] ^= 1u8 << rng.next_usize(8);
                m
            }
            1 => {
                let cut = rng.next_usize(valid.len());
                valid[..cut].to_vec()
            }
            2 => {
                let mut m = valid.clone();
                let extra = 1 + rng.next_usize(VSPK3_V1_PAD_QUANTUM);
                let mut pad = vec![0u8; extra];
                rng.fill_bytes(&mut pad);
                m.extend_from_slice(&pad);
                m
            }
            3 => {
                // Valid prefix + random 1024-byte body
                let mut m = Vec::with_capacity(VSPK3_V1_PREFIX_LEN + VSPK3_V1_PAD_QUANTUM);
                m.extend_from_slice(&valid[..VSPK3_V1_PREFIX_LEN]);
                let mut body = vec![0u8; VSPK3_V1_PAD_QUANTUM];
                rng.fill_bytes(&mut body);
                m.extend_from_slice(&body);
                m
            }
            _ => rng.random_vec(2200),
        };
        assert!(
            matches!(
                unseal_vspk3_v1(&mk, "dom", "aid", "ctx", &mutated),
                Err(VaultError::AuthenticationFailed)
            ),
            "vspk3_v1 iter={iter} unexpectedly passed"
        );
    }
}

#[test]
fn fuzz_vspk3_v2_stream_header_and_random_access_fail_closed() {
    let mut rng = Xorshift64Star::new(0x5653_504B_3302_0003);
    let mk = SecretKey32::from_bytes([0x91u8; 32]);

    // Multi-chunk baseline + fragmented reader roundtrip parity
    let mut plain = vec![0u8; 70_000];
    rng.fill_bytes(&mut plain);

    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        let valid = seal_vspk3_v2(&mk, alg, "vault", "model.bin", "prod", &plain).unwrap();
        let p64: &[u8; VSPK3_V2_PREFIX_LEN] = valid[..VSPK3_V2_PREFIX_LEN].try_into().unwrap();
        verify_vspk3_v2_header_commitment(&mk, alg, "vault", "model.bin", "prod", p64).unwrap();

        let mut out = Vec::new();
        let frag = FragmentedReader {
            data: &valid,
            pos: 0,
            step: 137,
        };
        let n =
            unseal_vspk3_v2_stream(&mk, alg, "vault", "model.bin", "prod", frag, &mut out).unwrap();
        assert_eq!(n as usize, plain.len());
        assert_eq!(out, plain);

        // Out-of-range random-access chunk index returns ChunkOutOfRange
        let mut ra =
            Vspk3V2RandomAccess::open(&mk, alg, "vault", "model.bin", "prod", Cursor::new(&valid))
                .unwrap();
        assert!(matches!(
            ra.read_chunk(ra.chunk_count()),
            Err(VaultError::ChunkOutOfRange)
        ));
        assert!(matches!(
            ra.read_chunk(u64::MAX),
            Err(VaultError::ChunkOutOfRange)
        ));

        // Exhaustively verify forbidden lookahead gap `(MAX_FINAL..MIN_TWO_CHUNKS)` writes 0 bytes
        for gap_body in (VSPK3_V2_MAX_FINAL_RECORD_LEN + 1)..VSPK3_V2_MIN_TWO_CHUNKS_LEN {
            let cut = VSPK3_V2_PREFIX_LEN + gap_body;
            let mut sink = Vec::new();
            assert!(matches!(
                unseal_vspk3_v2_stream(
                    &mk,
                    alg,
                    "vault",
                    "model.bin",
                    "prod",
                    Cursor::new(&valid[..cut]),
                    &mut sink
                ),
                Err(VaultError::AuthenticationFailed)
            ));
            assert!(
                sink.is_empty(),
                "gap body={gap_body} emitted plaintext before rejecting"
            );
        }
    }

    // 1,000 seeded mutations across both AEAD algorithms
    let single_plain = b"vspk3-v2-single-chunk-fuzz-seed";
    let valid_aes = seal_vspk3_v2(
        &mk,
        AeadAlg::Aes256Gcm,
        "vault",
        "small",
        "prod",
        single_plain,
    )
    .unwrap();
    let valid_chacha = seal_vspk3_v2(
        &mk,
        AeadAlg::ChaCha20Poly1305,
        "vault",
        "small",
        "prod",
        single_plain,
    )
    .unwrap();

    for iter in 0..1_000usize {
        let (alg, base) = if iter % 2 == 0 {
            (AeadAlg::Aes256Gcm, &valid_aes)
        } else {
            (AeadAlg::ChaCha20Poly1305, &valid_chacha)
        };

        // Header commitment fuzz
        let mut p64 = [0u8; VSPK3_V2_PREFIX_LEN];
        if iter % 3 == 0 {
            p64.copy_from_slice(&base[..VSPK3_V2_PREFIX_LEN]);
            p64[rng.next_usize(VSPK3_V2_PREFIX_LEN)] ^= 1u8 << rng.next_usize(8);
        } else {
            rng.fill_bytes(&mut p64);
        }
        assert!(matches!(
            verify_vspk3_v2_header_commitment(&mk, alg, "vault", "small", "prod", &p64),
            Err(VaultError::AuthenticationFailed)
        ));

        let mutated = match iter % 6 {
            0 => Vec::new(),
            1 => {
                let mut m = base.clone();
                let pos = rng.next_usize(m.len());
                m[pos] ^= 1u8 << rng.next_usize(8);
                m
            }
            2 => {
                let cut = rng.next_usize(base.len());
                base[..cut].to_vec()
            }
            3 => {
                let mut m = base.clone();
                let extra = 1 + rng.next_usize(128);
                let mut pad = vec![0u8; extra];
                rng.fill_bytes(&mut pad);
                m.extend_from_slice(&pad);
                m
            }
            4 => {
                // Valid 64B header commitment followed by random body of valid-looking length
                let body_len = match iter % 3 {
                    0 => VSPK3_V2_MIN_FINAL_RECORD_LEN,
                    1 => VSPK3_V2_INTERMEDIATE_RECORD_LEN,
                    _ => VSPK3_V2_MIN_FINAL_RECORD_LEN + rng.next_usize(1024),
                };
                let mut m = Vec::with_capacity(VSPK3_V2_PREFIX_LEN + body_len);
                m.extend_from_slice(&base[..VSPK3_V2_PREFIX_LEN]);
                let mut body = vec![0u8; body_len];
                rng.fill_bytes(&mut body);
                m.extend_from_slice(&body);
                m
            }
            _ => rng.random_vec(2048),
        };

        let mut sink = Vec::new();
        let frag = FragmentedReader {
            data: &mutated,
            pos: 0,
            step: 1 + rng.next_usize(19),
        };
        assert!(
            matches!(
                unseal_vspk3_v2_stream(&mk, alg, "vault", "small", "prod", frag, &mut sink),
                Err(VaultError::AuthenticationFailed)
            ),
            "vspk3_v2_stream iter={iter} unexpectedly succeeded"
        );
        assert!(matches!(
            unseal_vspk3_v2(&mk, alg, "vault", "small", "prod", &mutated),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            Vspk3V2RandomAccess::open(&mk, alg, "vault", "small", "prod", Cursor::new(&mutated)),
            Err(VaultError::AuthenticationFailed)
        ));
    }
}
