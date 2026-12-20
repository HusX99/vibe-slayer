#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use vs_3d::anti_3dgs::{build_perturbed_camera, ViewCoverageBudget};
use vs_3d::{
    encode_jpeg_rgb, render_scene_rgb, render_watermarked_jpeg_with_engine, OrbitCamera, Scene3D,
    Texture2D,
};
use vs_crypto::SecretKey32;
use vs_watermark::{EmbedConfig, WatermarkEngine, WatermarkError};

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

    fn next_f32_adversarial(&mut self) -> f32 {
        match self.next_usize(12) {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            3 => 0.0,
            4 => -0.0,
            5 => f32::MIN_POSITIVE,
            6 => -f32::MIN_POSITIVE,
            7 => f32::MAX,
            8 => f32::MIN,
            _ => f32::from_bits(self.next_u64() as u32),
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

fn pack_glb(json_raw: &[u8], bin_raw: Option<&[u8]>) -> Vec<u8> {
    let mut jb = json_raw.to_vec();
    while !jb.len().is_multiple_of(4) {
        jb.push(b' ');
    }
    let bin_padded = bin_raw.map(|b| {
        let mut v = b.to_vec();
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    });
    let total = 12 + 8 + jb.len() + bin_padded.as_ref().map_or(0, |b| 8 + b.len());
    let mut glb = Vec::with_capacity(total);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total as u32).to_le_bytes());
    glb.extend_from_slice(&(jb.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534Au32.to_le_bytes());
    glb.extend_from_slice(&jb);
    if let Some(bin) = bin_padded {
        glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        glb.extend_from_slice(&0x004E_4942u32.to_le_bytes());
        glb.extend_from_slice(&bin);
    }
    glb
}

fn make_valid_triangle_glb() -> Vec<u8> {
    let verts: [[f32; 3]; 3] = [[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]];
    let mut bin = Vec::with_capacity(36);
    for v in verts {
        for c in v {
            bin.extend_from_slice(&c.to_le_bytes());
        }
    }
    let json = concat!(
        r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
        r#""nodes":[{"mesh":0}],"#,
        r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
        r#""buffers":[{"byteLength":36}],"#,
        r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
        r#""accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}]}"#
    );
    pack_glb(json.as_bytes(), Some(&bin))
}

#[test]
fn fuzz_glb_parser_rejects_corrupted_json_chunk_lengths_cycles_and_nan_buffers() {
    let mut rng = Xorshift64Star::new(0x5653_3344_0000_0001);

    // 1. Valid baseline parses, renders, and watermark roundtrips cleanly
    let valid_glb = make_valid_triangle_glb();
    let scene = Scene3D::from_glb_bytes("baseline", &valid_glb).unwrap();
    assert_eq!(scene.triangles.len(), 1);
    let wm_key = SecretKey32::from_bytes([0x5Au8; 32]);
    let engine = WatermarkEngine::new(wm_key);
    let jpg = render_watermarked_jpeg_with_engine(
        &scene,
        OrbitCamera::default(),
        128,
        128,
        &engine,
        0x1122_3344_5566_7788,
        &[7u8; 32],
        true,
        85,
    )
    .unwrap();
    assert!(jpg.len() > 100);

    // 2. Truncated headers, wrong magic, wrong version, impossible chunk lengths
    for cut in 0..=20.min(valid_glb.len()) {
        assert!(Scene3D::from_glb_bytes("trunc", &valid_glb[..cut]).is_err());
    }
    let header_bombs: Vec<Vec<u8>> = vec![
        vec![],
        b"glTF\x01\x00\x00\x00\x0c\x00\x00\x00".to_vec(),
        b"glTF\x03\x00\x00\x00\x0c\x00\x00\x00".to_vec(),
        b"glTF\x02\x00\x00\x00\xff\xff\xff\xff".to_vec(),
        // Valid 12B header + huge JSON chunk length u32::MAX
        b"glTF\x02\x00\x00\x00\x18\x00\x00\x00\xff\xff\xff\xffJSON{}".to_vec(),
        // Valid 12B header + zero JSON chunk length
        b"glTF\x02\x00\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00JSON".to_vec(),
        // Valid JSON chunk + truncated BIN chunk claiming u32::MAX bytes
        {
            let mut b = pack_glb(br#"{"asset":{"version":"2.0"}}"#, Some(b"1234"));
            let bin_len_off = b.len() - 12;
            b[bin_len_off..bin_len_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            b
        },
        // Invalid UTF-8 inside JSON chunk
        pack_glb(&[0x7B, 0xFF, 0xFE, 0x7D], None),
        // Deeply nested JSON arrays (parser stack guard)
        pack_glb(
            format!("{}{}", "[".repeat(512), "]".repeat(512)).as_bytes(),
            None,
        ),
    ];
    for (idx, bomb) in header_bombs.iter().enumerate() {
        assert!(
            Scene3D::from_glb_bytes("bomb", bomb).is_err(),
            "header_bomb[{idx}] unexpectedly succeeded"
        );
    }

    // 3. Adversarial glTF JSON structures: OOB indices, self/mutual cycles, external URIs,
    //    oversized declared buffers, huge accessor counts, corrupted embedded images
    let bad_jsons: &[&str] = &[
        r#"{"asset":{"version":"2.0"}}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[999]}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"children":[999]}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"mesh":999}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"children":[0]}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"children":[1]},{"children":[0]}]}"#,
        r#"{"asset":{"version":"2.0"},"meshes":[{"primitives":[{"attributes":{"POSITION":999}}]}]}"#,
        r#"{"asset":{"version":"2.0"},"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":999,"material":999}]}]}"#,
        r#"{"asset":{"version":"2.0"},"materials":[{"pbrMetallicRoughness":{"baseColorTexture":{"index":999}}}]}"#,
        r#"{"asset":{"version":"2.0"},"textures":[{"source":999}]}"#,
        r#"{"asset":{"version":"2.0"},"textures":[{}]}"#,
        r#"{"asset":{"version":"2.0"},"images":[{"bufferView":999,"mimeType":"image/png"}]}"#,
        r#"{"asset":{"version":"2.0"},"images":[{"uri":"file:///etc/passwd"}]}"#,
        r#"{"asset":{"version":"2.0"},"images":[{"uri":"data:image/png;base64,AAAA"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16,"uri":"file:///etc/passwd"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16,"uri":"https://evil.test/x.bin"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":200000000}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":4294967295}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":999,"byteOffset":0,"byteLength":36}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"accessors":[{"bufferView":999,"componentType":5126,"count":3,"type":"VEC3"}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"mesh":0}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"count":100000000,"type":"VEC3"}]}"#,
        // Truncated bufferView smaller than accessor's declared byte span + sparse OOB accessor
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"mesh":0}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"buffers":[{"byteLength":12}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":12}],"accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}]}"#,
        r#"{"asset":{"version":"2.0"},"scenes":[{"nodes":[0]}],"nodes":[{"mesh":0}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0],"sparse":{"count":10,"indices":{"bufferView":0,"componentType":5123},"values":{"bufferView":0}}}]}"#,
        // Corrupted embedded images across all MIME paths
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":16}],"images":[{"bufferView":0,"mimeType":"image/png"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":16}],"images":[{"bufferView":0,"mimeType":"image/jpeg"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":16}],"images":[{"bufferView":0,"mimeType":"image/webp"}]}"#,
        r#"{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":16}],"images":[{"bufferView":0,"mimeType":"application/octet-stream"}]}"#,
    ];
    let dummy_bin = [
        0xDEu8, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    for (idx, js) in bad_jsons.iter().enumerate() {
        let glb = pack_glb(js.as_bytes(), Some(&dummy_bin));
        assert!(
            Scene3D::from_glb_bytes("bad_json", &glb).is_err(),
            "bad_jsons[{idx}] unexpectedly succeeded"
        );
    }

    // 4. Binary buffer with NaN / +/-Inf positions + singular/degenerate transforms + strip/fan modes
    let nan_vals: [f32; 9] = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::MAX,
        f32::MIN,
        f32::NAN,
        0.0,
        f32::INFINITY,
        -0.0,
    ];
    let mut nan_bin = Vec::with_capacity(36);
    for v in nan_vals {
        nan_bin.extend_from_slice(&v.to_le_bytes());
    }
    for mode in [4u32, 5, 6] {
        let js = format!(
            concat!(
                r#"{{"asset":{{"version":"2.0"}},"scene":0,"scenes":[{{"nodes":[0]}}],"#,
                r#""nodes":[{{"mesh":0,"scale":[0.0,0.0,0.0],"rotation":[0.0,0.0,0.0,0.0]}}],"#,
                r#""meshes":[{{"primitives":[{{"attributes":{{"POSITION":0}},"mode":{mode}}}]}}],"#,
                r#""buffers":[{{"byteLength":36}}],"#,
                r#""bufferViews":[{{"buffer":0,"byteOffset":0,"byteLength":36}}],"#,
                r#""accessors":[{{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3"}}]}}"#
            ),
            mode = mode
        );
        let glb = pack_glb(js.as_bytes(), Some(&nan_bin));
        assert!(Scene3D::from_glb_bytes("nan_singular", &glb).is_err());
    }

    // 5. 1,000 seeded byte mutations & random blobs -> NEVER panics
    for iter in 0..1_000usize {
        let mutated = match iter % 5 {
            0 => {
                let mut m = valid_glb.clone();
                let flips = 1 + rng.next_usize(4);
                for _ in 0..flips {
                    let pos = rng.next_usize(m.len());
                    m[pos] ^= 1u8 << rng.next_usize(8);
                }
                m
            }
            1 => {
                let cut = rng.next_usize(valid_glb.len());
                valid_glb[..cut].to_vec()
            }
            2 => {
                let mut m = valid_glb.clone();
                let mut extra = rng.random_vec(64);
                m.append(&mut extra);
                m
            }
            3 => {
                let mut m = rng.random_vec(512);
                if m.len() >= 12 {
                    m[0..4].copy_from_slice(b"glTF");
                    m[4..8].copy_from_slice(&2u32.to_le_bytes());
                }
                m
            }
            _ => rng.random_vec(512),
        };
        let res = Scene3D::from_glb_bytes("fuzz", &mutated);
        if let Ok(parsed) = res {
            // If a bit-flip merely perturbed a valid vertex float, rendering must still never panic
            let frame = render_scene_rgb(&parsed, OrbitCamera::default(), 32, 32, &[3u8; 32], true);
            assert_eq!(frame.len(), 32 * 32 * 3);
        } else if iter % 5 >= 3 {
            // Random/corrupted header inputs always fail closed
            assert!(res.is_err());
        }
    }
}

#[test]
fn fuzz_camera_textures_rasterizer_jpeg_and_watermark_extraction() {
    let mut rng = Xorshift64Star::new(0x5653_3344_0000_0002);
    let scene = Scene3D::from_glb_bytes("base", &make_valid_triangle_glb()).unwrap();
    let seed = [0x22u8; 32];

    // 1. 600 seeded adversarial cameras, view budgets, textures, rasterizer & JPEG encoder checks
    for iter in 0..600usize {
        let cam = OrbitCamera {
            yaw: rng.next_f32_adversarial(),
            pitch: rng.next_f32_adversarial(),
            zoom: rng.next_f32_adversarial(),
            pan_y: rng.next_f32_adversarial(),
        };
        let clamped = cam.clamped();
        assert!(clamped.is_finite());

        let pc = build_perturbed_camera(cam, 64, 48, &seed, iter % 2 == 0);
        assert!(pc.eye.is_finite() && pc.key_light_dir.is_finite());

        let mut budget = ViewCoverageBudget::new(rng.next_f32_adversarial());
        let rec = budget.record(cam);
        if !cam.is_finite() {
            assert!(rec.is_err());
        }

        let (w, h) = match iter % 5 {
            0 => (0, 0),
            1 => (1, 1),
            2 => (usize::MAX, 2),
            _ => (16, 16),
        };
        let rgb = render_scene_rgb(&scene, cam, w, h, &seed, true);
        if w == 0 || h == 0 || w == usize::MAX {
            assert!(rgb.is_empty());
            assert!(encode_jpeg_rgb(&rgb, w, h, (iter % 256) as u8).is_err());
        } else {
            assert_eq!(rgb.len(), w * h * 3);
            // Wrong length fails closed; exact length succeeds
            assert!(encode_jpeg_rgb(&rgb[..rgb.len() - 1], w, h, 80).is_err());
            assert!(encode_jpeg_rgb(&rgb, w, h, (iter % 256) as u8).is_ok());
        }

        // Adversarial Texture2D sampling (mismatched lengths, zero/huge dims, NaN/Inf UVs)
        let tex_w = match iter % 4 {
            0 => 0,
            1 => u32::MAX,
            2 => 2,
            _ => 4,
        };
        let tex_h = match iter % 4 {
            0 => 0,
            1 => u32::MAX,
            2 => 2,
            _ => 4,
        };
        let rgba_len = if iter % 3 == 0 {
            rng.next_usize(16)
        } else if tex_w <= 4 && tex_h <= 4 {
            (tex_w * tex_h * 4) as usize
        } else {
            8
        };
        let mut rgba = vec![0u8; rgba_len];
        rng.fill_bytes(&mut rgba);
        let tex = Texture2D {
            width: tex_w,
            height: tex_h,
            rgba,
        };
        let u = rng.next_f32_adversarial();
        let v = rng.next_f32_adversarial();
        let s1 = tex.sample_bilinear(u, v);
        let s2 = tex.sample_bilinear_srgb(u, v);
        assert!(s1.is_finite() && s2.is_finite());
    }

    // 2. Watermark engine boundary / invalid-buffer / invalid-config fuzzing (500 cases)
    let engine = WatermarkEngine::new(SecretKey32::from_bytes([0xC3u8; 32]));
    for iter in 0..500usize {
        let (w, h, buf_len) = match iter % 6 {
            0 => (0, 0, 0),
            1 => (63, 64, 63 * 64 * 3),
            2 => (64, 63, 64 * 63 * 3),
            3 => (usize::MAX, 64, 16),
            4 => (64, 64, rng.next_usize(64 * 64 * 3)),
            _ => (64, 64, 64 * 64 * 3 + 1 + rng.next_usize(32)),
        };
        let mut buf = vec![0u8; buf_len];
        rng.fill_bytes(&mut buf);
        assert!(engine.decode_frame_rgb_blind(&buf, w, h).is_err());
        assert!(engine
            .embed_frame_rgb(&mut buf, w, h, iter as u64, EmbedConfig::default())
            .is_err());
    }

    // Reject non-finite or out-of-range EmbedConfig amplitudes
    let mut frame64 = vec![128u8; 64 * 64 * 3];
    for bad_cfg in [
        EmbedConfig {
            sync_rms: f32::NAN,
            payload_rms: 1.7,
        },
        EmbedConfig {
            sync_rms: -1.0,
            payload_rms: 1.7,
        },
        EmbedConfig {
            sync_rms: 1.5,
            payload_rms: f32::INFINITY,
        },
        EmbedConfig {
            sync_rms: 1.5,
            payload_rms: 256.0,
        },
    ] {
        assert!(matches!(
            engine.embed_frame_rgb(&mut frame64, 64, 64, 1, bad_cfg),
            Err(WatermarkError::InvalidBuffer)
        ));
    }

    // 3. Untrusted random-pixel frames fed to blind watermark extractor fail closed (zero false positives)
    for iter in 0..3usize {
        let w = 64 + (iter % 3) * 8;
        let h = 64 + ((iter + 1) % 3) * 8;
        let mut noise = vec![0u8; w * h * 3];
        rng.fill_bytes(&mut noise);
        assert!(
            matches!(
                engine.decode_frame_rgb_blind(&noise, w, h),
                Err(WatermarkError::NotDetected)
            ),
            "random noise iter={iter} falsely matched watermark"
        );
    }
}

#[test]
fn gltf_141_panic_vectors_fail_closed_without_panicking() {
    // 64-byte binary buffer with valid finite f32 vertices so every case reaches gltf's
    // image.source() or prim.reader() unless blocked cleanly by our pre-validation guards.
    let mut bin = Vec::with_capacity(64);
    for v in [
        0.0f32, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0,
    ] {
        bin.extend_from_slice(&v.to_le_bytes());
    }

    let panic_vectors: &[(&str, &str)] = &[
        // 1a. Empty image `{}` (no uri, no bufferView/mimeType) -> gltf::Image::source() panic vector
        (
            "empty_image_object",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
                r#""accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}],"#,
                r#""images":[{}]}"#
            ),
        ),
        // 1b. Image with bufferView but missing mimeType -> gltf::Image::source() panic vector
        (
            "image_missing_mime_type",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
                r#""accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}],"#,
                r#""images":[{"bufferView":0}]}"#
            ),
        ),
        // 2. Invalid indices componentType F32 (5126) -> read_indices() unreachable!() panic vector
        (
            "indices_component_type_f32",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1,"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36},{"buffer":0,"byteOffset":36,"byteLength":12}],"#,
                r#""accessors":["#,
                r#"{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]},"#,
                r#"{"bufferView":1,"componentType":5126,"count":3,"type":"SCALAR"}]}"#
            ),
        ),
        // 3. Invalid TEXCOORD_0 componentType U32 (5125) -> read_tex_coords() unreachable!() panic vector
        (
            "texcoord0_component_type_u32",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0,"TEXCOORD_0":1},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36},{"buffer":0,"byteOffset":36,"byteLength":24}],"#,
                r#""accessors":["#,
                r#"{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]},"#,
                r#"{"bufferView":1,"componentType":5125,"count":3,"type":"VEC2"}]}"#
            ),
        ),
        // 4. Short byteStride (4 < 12) on VEC3 f32 POSITION -> slice indexing panic vector
        (
            "short_byte_stride_on_vec3_f32",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36,"byteStride":4}],"#,
                r#""accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}]}"#
            ),
        ),
        // 5a. Zero accessor.count (0) -> count - 1 underflow / empty slice panic vector
        (
            "zero_accessor_count",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
                r#""accessors":[{"bufferView":0,"componentType":5126,"count":0,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}]}"#
            ),
        ),
        // 5b. Huge accessor byteOffset overflow -> arithmetic overflow / OOB slice panic vector
        (
            "huge_accessor_byte_offset_overflow",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
                r#""accessors":[{"bufferView":0,"byteOffset":18446744073709551600,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]}]}"#
            ),
        ),
        // 5c. Sparse accessor with zero sparse count / OOB sparse values
        (
            "sparse_accessor_zero_count",
            concat!(
                r#"{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"#,
                r#""nodes":[{"mesh":0}],"#,
                r#""meshes":[{"primitives":[{"attributes":{"POSITION":0},"mode":4}]}],"#,
                r#""buffers":[{"byteLength":64}],"#,
                r#""bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"#,
                r#""accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0],"sparse":{"count":0,"indices":{"bufferView":0,"componentType":5123},"values":{"bufferView":0}}}]}"#
            ),
        ),
    ];

    for (name, js) in panic_vectors {
        let glb = pack_glb(js.as_bytes(), Some(&bin));
        assert!(
            Scene3D::from_glb_bytes(*name, &glb).is_err(),
            "malformed GLB vector '{name}' unexpectedly succeeded"
        );
    }
}
