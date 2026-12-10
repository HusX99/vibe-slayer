package vibeslayer

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
)

func TestVspk3V2StreamRoundtripAndUnifiedAuthErrors(t *testing.T) {
	var mk [32]byte
	for i := range mk {
		mk[i] = byte(i*7 + 3)
	}

	sizes := []int{0, 1, 1020, 1024, 65535, 65536, 65537, 200000}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		for i := range plain {
			plain[i] = byte((i*31 + 17) & 0xff)
		}
		sealed, err := SealVspk3V2(mk, "weights", "model-v2", "prod", plain)
		if err != nil {
			t.Fatalf("size %d seal failed: %v", sz, err)
		}
		opened, err := UnsealVspk3V2(mk, "weights", "model-v2", "prod", sealed)
		if err != nil {
			t.Fatalf("size %d unseal failed: %v", sz, err)
		}
		if !bytes.Equal(opened, plain) {
			t.Fatalf("size %d plaintext mismatch", sz)
		}

		// Tamper ciphertext byte -> unified ErrVaultAuthFailed
		tampered := append([]byte(nil), sealed...)
		tampered[len(tampered)-1] ^= 0x42
		if _, err := UnsealVspk3V2(mk, "weights", "model-v2", "prod", tampered); !errors.Is(err, ErrVaultAuthFailed) {
			t.Fatalf("size %d tampered expected ErrVaultAuthFailed, got %v", sz, err)
		}

		// Wrong key -> identical unified ErrVaultAuthFailed (no error oracle!)
		wrongKey := mk
		wrongKey[0] ^= 0x01
		if _, err := UnsealVspk3V2(wrongKey, "weights", "model-v2", "prod", sealed); !errors.Is(err, ErrVaultAuthFailed) {
			t.Fatalf("size %d wrong key expected ErrVaultAuthFailed, got %v", sz, err)
		}

		// Wrong context -> identical unified ErrVaultAuthFailed
		if _, err := UnsealVspk3V2(mk, "weights", "model-v2", "staging", sealed); !errors.Is(err, ErrVaultAuthFailed) {
			t.Fatalf("size %d wrong context expected ErrVaultAuthFailed, got %v", sz, err)
		}
	}

	// Chunk reordering rejection on multi-chunk container
	plain := bytes.Repeat([]byte("A"), 150000)
	sealed, err := SealVspk3V2(mk, "weights", "reorder", "prod", plain)
	if err != nil {
		t.Fatal(err)
	}
	reordered := append([]byte(nil), sealed...)
	c0Start := Vspk3V2PrefixLen
	c1Start := Vspk3V2PrefixLen + Vspk3V2IntermediateRecordLen
	tmp := append([]byte(nil), reordered[c0Start:c1Start]...)
	copy(reordered[c0Start:c1Start], reordered[c1Start:c1Start+Vspk3V2IntermediateRecordLen])
	copy(reordered[c1Start:c1Start+Vspk3V2IntermediateRecordLen], tmp)
	if _, err := UnsealVspk3V2(mk, "weights", "reorder", "prod", reordered); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatalf("expected reordered chunks to fail with ErrVaultAuthFailed, got %v", err)
	}
}

func TestInteropWithRustVspk3V2(t *testing.T) {
	v2Path := os.Getenv("VS_INTEROP_V3V2_FILE")
	keyHex := os.Getenv("VS_INTEROP_V3V2_KEY")
	if v2Path == "" || keyHex == "" {
		t.Skip("VS_INTEROP_V3V2_FILE not set")
	}
	rawKey, err := hex.DecodeString(keyHex)
	if err != nil || len(rawKey) != 32 {
		t.Fatalf("bad key: %v", err)
	}
	var mk [32]byte
	copy(mk[:], rawKey)

	f, err := os.Open(v2Path)
	if err != nil {
		t.Fatalf("open v2: %v", err)
	}
	defer f.Close()

	var out bytes.Buffer
	if _, err := UnsealVspk3V2Stream(mk, "backend", "svc-v2-stream", "prod-cluster", f, &out); err != nil {
		t.Fatalf("UnsealVspk3V2Stream failed: %v", err)
	}
	if out.String() != "POLYGLOT_VSPK3_V2_STREAM_RUST_TO_GO_2026_OK" {
		t.Fatalf("unexpected v2 plaintext: %q", out.String())
	}
}

func TestInteropWithRustVspk2(t *testing.T) {
	vspkPath := os.Getenv("VS_INTEROP_FILE")
	keyHex := os.Getenv("VS_INTEROP_KEY")
	if vspkPath == "" || keyHex == "" {
		t.Skip("VS_INTEROP_FILE not set")
	}
	rawKey, err := hex.DecodeString(keyHex)
	if err != nil || len(rawKey) != 32 {
		t.Fatalf("bad key: %v", err)
	}
	var mk [32]byte
	copy(mk[:], rawKey)

	blob, err := os.ReadFile(vspkPath)
	if err != nil {
		t.Fatalf("read vspk: %v", err)
	}

	p := &Policy{
		Enabled:   true,
		MasterKey: mk,
		Actions: map[string]ActionRule{
			"cfg.read": {
				Domain:  "backend",
				Context: "prod-cluster",
				AssetID: "shared-cfg-v1",
				Params: map[string]ParamRule{
					"seats": {Kind: ParamInt, Min: 1, Max: 100},
				},
			},
		},
	}

	if _, err := p.UnsealActionVspk2("cfg.read", map[string]any{"seats": int64(999)}, blob); err == nil {
		t.Fatal("expected out-of-range seats to fail")
	}

	plain, err := p.UnsealActionVspk2("cfg.read", map[string]any{"seats": int64(10)}, blob)
	if err != nil {
		t.Fatalf("UnsealActionVspk2 failed: %v", err)
	}
	if string(plain) != "POLYGLOT_PAYLOAD_RUST_TO_C_GO_2026_OK" {
		t.Fatalf("unexpected plaintext: %q", string(plain))
	}
}

func TestInteropWithRustVspk3(t *testing.T) {
	vspk3Path := os.Getenv("VS_INTEROP_V3_FILE")
	keyHex := os.Getenv("VS_INTEROP_V3_KEY")
	if vspk3Path == "" || keyHex == "" {
		t.Skip("VS_INTEROP_V3_FILE not set")
	}
	rawKey, err := hex.DecodeString(keyHex)
	if err != nil || len(rawKey) != 32 {
		t.Fatalf("bad key: %v", err)
	}
	var mk [32]byte
	copy(mk[:], rawKey)

	blob, err := os.ReadFile(vspk3Path)
	if err != nil {
		t.Fatalf("read vspk3: %v", err)
	}

	p := &Policy{
		Enabled:   true,
		MasterKey: mk,
		Actions: map[string]ActionRule{
			"cfg.read.v3": {
				Domain:  "backend",
				Context: "prod-cluster",
				AssetID: "svc-secrets-v3",
				Params: map[string]ParamRule{
					"tier":    {Kind: ParamStr},
					"enabled": {Kind: ParamBool},
				},
			},
		},
	}

	validArgs := map[string]any{"tier": "enterprise", "enabled": true}
	plain, err := p.UnsealActionVspk3("cfg.read.v3", validArgs, "svc-secrets-v3", blob)
	if err != nil {
		t.Fatalf("UnsealActionVspk3 failed: %v", err)
	}
	if string(plain) != "POLYGLOT_VSPK3_RUST_TO_C_GO_2026_OK" {
		t.Fatalf("unexpected vspk3 plaintext: %q", string(plain))
	}
	if _, err := p.UnsealActionVspk3("cfg.read.v3", validArgs, "wrong-asset", blob); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatal("expected wrong assetId to fail with ErrVaultAuthFailed")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x55
	if _, err := p.UnsealActionVspk3("cfg.read.v3", validArgs, "svc-secrets-v3", tampered); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatal("expected tampered ciphertext to fail with ErrVaultAuthFailed")
	}
	pWrong := *p
	pWrong.MasterKey[0] ^= 0x01
	if _, err := pWrong.UnsealActionVspk3("cfg.read.v3", validArgs, "svc-secrets-v3", blob); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatal("expected wrong key to fail with ErrVaultAuthFailed")
	}
}

func TestParamStrMinMaxBoundsEnforcement(t *testing.T) {
	p := &Policy{
		Enabled: true,
		Actions: map[string]ActionRule{
			"user.lookup": {
				Domain:  "auth",
				Context: "prod",
				AssetID: "users",
				Params: map[string]ParamRule{
					"handle": {Kind: ParamStr, Min: 3, Max: 8},
					"note":   {Kind: ParamStr}, // unconstrained when Min==0 && Max==0
				},
			},
		},
	}

	if _, err := p.ValidateAction("user.lookup", map[string]any{"handle": "alice", "note": ""}); err != nil {
		t.Fatalf("expected valid ParamStr within [3,8] to succeed, got %v", err)
	}
	if _, err := p.ValidateAction("user.lookup", map[string]any{"handle": "a✨b", "note": "unicode-3-runes"}); err != nil {
		t.Fatalf("expected 3-rune UTF-8 string to satisfy Min=3, got %v", err)
	}
	if _, err := p.ValidateAction("user.lookup", map[string]any{"handle": "ab", "note": ""}); err == nil {
		t.Fatal("expected string shorter than Min=3 to fail")
	}
	if _, err := p.ValidateAction("user.lookup", map[string]any{"handle": "123456789", "note": ""}); err == nil {
		t.Fatal("expected string longer than Max=8 to fail")
	}
	if _, err := p.ValidateAction("user.lookup", map[string]any{"handle": 123, "note": ""}); err == nil {
		t.Fatal("expected non-string value to fail with BAD_PARAM_TYPE")
	}
}

// Standalone RFC 8439 §2.8.2 ChaCha20-Poly1305 KAT exercising the Rust `vs-ffi` (`ring`) bridge
// unconditionally even without Rust CLI interop env vars.
func TestLegacyChaCha20Poly1305Rfc8439Kat(t *testing.T) {
	keyBytes, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonceBytes, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	ct, _ := hex.DecodeString(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
			"3ff4def08e4b7a9de576d26586cec64b6116",
	)
	tag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")
	expectedPlain := "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

	var key [32]byte
	var nonce [12]byte
	copy(key[:], keyBytes)
	copy(nonce[:], nonceBytes)

	plain, err := chacha20Poly1305Open(key, nonce, aad, ct, tag)
	if err != nil {
		t.Fatalf("RFC 8439 §2.8.2 KAT open failed: %v", err)
	}
	if string(plain) != expectedPlain {
		t.Fatalf("unexpected KAT plaintext: %q", string(plain))
	}

	// 1-bit flip in tag, ciphertext, and AAD must all fail
	badTag := append([]byte(nil), tag...)
	badTag[15] ^= 0x01
	if _, err := chacha20Poly1305Open(key, nonce, aad, ct, badTag); err == nil {
		t.Fatal("expected flipped tag to fail")
	}
	badCt := append([]byte(nil), ct...)
	badCt[0] ^= 0x01
	if _, err := chacha20Poly1305Open(key, nonce, aad, badCt, tag); err == nil {
		t.Fatal("expected flipped ct to fail")
	}
	badAad := append([]byte(nil), aad...)
	badAad[0] ^= 0x01
	if _, err := chacha20Poly1305Open(key, nonce, badAad, ct, tag); err == nil {
		t.Fatal("expected flipped aad to fail")
	}
}

func TestVspk3V2ForbiddenGapAndTrailingBytesRejected(t *testing.T) {
	var mk [32]byte
	for i := range mk {
		mk[i] = byte(i*11 + 5)
	}
	sealed, err := SealVspk3V2(mk, "weights", "gap-test", "prod", bytes.Repeat([]byte("X"), 70000))
	if err != nil {
		t.Fatal(err)
	}
	// Trailing byte must fail
	withTrail := append(append([]byte(nil), sealed...), 0x00)
	if _, err := UnsealVspk3V2(mk, "weights", "gap-test", "prod", withTrail); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatalf("expected trailing byte to fail, got %v", err)
	}
	// Forbidden gap body sizes [66609..66655] after prefix must fail
	for _, bodyLen := range []int{0, 63, 1071, 66609, 66630, 66655} {
		truncLen := Vspk3V2PrefixLen + bodyLen
		if truncLen > len(sealed) {
			continue
		}
		if _, err := UnsealVspk3V2(mk, "weights", "gap-test", "prod", sealed[:truncLen]); !errors.Is(err, ErrVaultAuthFailed) {
			t.Fatalf("expected truncated bodyLen=%d to fail, got %v", bodyLen, err)
		}
	}
}

type panickingReader struct{}

func (panickingReader) Read(p []byte) (int, error) {
	panic("reader callback boom")
}

type partialErrReader struct {
	sent bool
	err  error
}

func (r *partialErrReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, []byte("partial-plaintext"))
		return n, r.err
	}
	return 0, io.EOF
}

type zeroThenHelloReader struct {
	step int
}

func (r *zeroThenHelloReader) Read(p []byte) (int, error) {
	r.step++
	if r.step == 1 {
		return 0, nil
	}
	if r.step == 2 {
		return copy(p, []byte("hello")), io.EOF
	}
	return 0, io.EOF
}

func TestStreamCallbackPanicRecoveryAndPartialReadError(t *testing.T) {
	var mk [32]byte
	for i := range mk {
		mk[i] = byte(i*13 + 7)
	}

	// 1. A panicking io.Reader must never unwind across the C/Rust FFI boundary,
	//    must re-panic in Go after FFI returns, and must leave subsequent FFI calls healthy.
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		var out bytes.Buffer
		_, _ = SealVspk3V2Stream(mk, "weights", "panic-test", "prod", panickingReader{}, &out)
	}()
	if recovered != "reader callback boom" {
		t.Fatalf("expected re-panicked value %q, got %v", "reader callback boom", recovered)
	}

	// Subsequent roundtrip must remain completely unaffected.
	plain := []byte("healthy-after-callback-panic")
	sealed, err := SealVspk3V2(mk, "weights", "panic-test", "prod", plain)
	if err != nil {
		t.Fatalf("seal after panic recovery failed: %v", err)
	}
	opened, err := UnsealVspk3V2(mk, "weights", "panic-test", "prod", sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("unseal after panic recovery failed: err=%v, plain=%q", err, opened)
	}

	// 2. An io.Reader returning (n > 0, non-EOF err) followed by io.EOF must fail SealVspk3V2Stream
	//    with that exact sentinel error instead of silently sealing truncated data.
	sentinel := errors.New("disk read interrupted")
	var out bytes.Buffer
	_, err = SealVspk3V2Stream(mk, "weights", "partial-err", "prod", &partialErrReader{err: sentinel}, &out)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel read error %v, got %v", sentinel, err)
	}

	// 3. An io.Reader returning (0, nil) once before ("hello", io.EOF) must not be mistaken for EOF.
	var zeroOut bytes.Buffer
	if _, err := SealVspk3V2Stream(mk, "weights", "zero-read", "prod", &zeroThenHelloReader{}, &zeroOut); err != nil {
		t.Fatalf("seal with initial (0, nil) read failed: %v", err)
	}
	gotHello, err := UnsealVspk3V2(mk, "weights", "zero-read", "prod", zeroOut.Bytes())
	if err != nil || string(gotHello) != "hello" {
		t.Fatalf("expected unsealed \"hello\" after initial (0, nil) read, got err=%v plain=%q", err, gotHello)
	}

	// 4. Embedded NUL byte in VSPK3 v2 metadata must roundtrip cleanly.
	sealedNul, err := SealVspk3V2(mk, "weights", "model\x00blue", "prod", []byte("nul-meta-ok"))
	if err != nil {
		t.Fatalf("seal with embedded NUL assetID failed: %v", err)
	}
	openedNul, err := UnsealVspk3V2(mk, "weights", "model\x00blue", "prod", sealedNul)
	if err != nil || string(openedNul) != "nul-meta-ok" {
		t.Fatalf("unseal with embedded NUL assetID failed: err=%v plain=%q", err, openedNul)
	}
	if _, err := UnsealVspk3V2(mk, "weights", "model", "prod", sealedNul); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatalf("expected truncated assetID without NUL suffix to fail, got %v", err)
	}

	// 5. Writer errors on UnsealVspk3V2Stream must propagate unchanged (not masked as ErrVaultAuthFailed),
	//    and SealVspk3V2Stream errors after prefix write must report the exact written byte count.
	diskFull := errors.New("disk full")
	if _, err := UnsealVspk3V2Stream(mk, "weights", "zero-read", "prod", bytes.NewReader(zeroOut.Bytes()), failingWriter{err: diskFull}); !errors.Is(err, diskFull) {
		t.Fatalf("expected writer error %v, got %v", diskFull, err)
	}
	var partialOut bytes.Buffer
	written, err := SealVspk3V2Stream(mk, "weights", "partial-err", "prod", &partialErrReader{err: sentinel}, &partialOut)
	if !errors.Is(err, sentinel) || written < Vspk3V2PrefixLen || written != int64(partialOut.Len()) {
		t.Fatalf("expected written>=%d and written==buf.Len(%d) with err=%v, got written=%d err=%v", Vspk3V2PrefixLen, partialOut.Len(), sentinel, written, err)
	}

	// 6. Invalid UTF-8 metadata is rejected cleanly (matching Rust vs-vault UTF-8 metadata invariant).
	if _, err := SealVspk3V2(mk, "weights", "model\xff", "prod", []byte("hi")); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatalf("expected invalid UTF-8 assetID seal to fail with ErrVaultAuthFailed, got %v", err)
	}
	if _, err := UnsealVspk3V2(mk, "weights", "model\xff", "prod", zeroOut.Bytes()); !errors.Is(err, ErrVaultAuthFailed) {
		t.Fatalf("expected invalid UTF-8 assetID unseal to fail with ErrVaultAuthFailed, got %v", err)
	}

	// 7. Transient (0, nil) retry limit: 99 empty reads succeed, 100 consecutive empty reads fail with io.ErrNoProgress.
	var retryOk bytes.Buffer
	if _, err := SealVspk3V2Stream(mk, "weights", "retry-99", "prod", &emptyThenDataReader{emptyReads: 99, data: []byte("ok99")}, &retryOk); err != nil {
		t.Fatalf("expected 99 transient empty reads to succeed, got %v", err)
	}
	got99, err := UnsealVspk3V2(mk, "weights", "retry-99", "prod", retryOk.Bytes())
	if err != nil || string(got99) != "ok99" {
		t.Fatalf("expected unsealed \"ok99\", got err=%v plain=%q", err, got99)
	}
	var retryFail bytes.Buffer
	if _, err := SealVspk3V2Stream(mk, "weights", "retry-100", "prod", &emptyThenDataReader{emptyReads: 100, data: []byte("never")}, &retryFail); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected 100 consecutive empty reads to return io.ErrNoProgress, got %v", err)
	}
}

type emptyThenDataReader struct {
	emptyReads int
	seen       int
	data       []byte
}

func (r *emptyThenDataReader) Read(p []byte) (int, error) {
	if r.seen < r.emptyReads {
		r.seen++
		return 0, nil
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, io.EOF
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}
