package vibeslayer

/*
#cgo CFLAGS: -I${SRCDIR}/../sdk_c
#cgo linux LDFLAGS: ${SRCDIR}/../bin/libvibeslayer.a -lpthread -ldl -lm
#cgo darwin LDFLAGS: ${SRCDIR}/../bin/libvibeslayer.a -lm
#cgo windows LDFLAGS: ${SRCDIR}/../bin/win64/libvibeslayer.a -lws2_32 -luserenv -lbcrypt -lntdll
#include <stdlib.h>
#include <stdint.h>
#include "vibeslayer.h"

extern int64_t goVsReadCb(uintptr_t ctx, uint8_t *buf, size_t len);
extern int64_t goVsWriteCb(uintptr_t ctx, uint8_t *buf, size_t len);

int64_t vsWriteCbTrampoline(uintptr_t ctx, const uint8_t *buf, size_t len) {
	return goVsWriteCb(ctx, (uint8_t *)buf, len);
}
*/
import "C"

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/cgo"
	"strings"
	"unicode/utf8"
	"unsafe"
)

// ErrVaultAuthFailed is the single unified opaque authentication error returned on any
// commitment, AEAD tag, chunk counter, or final-chunk padding/length failure.
var ErrVaultAuthFailed = errors.New("VAULT_AUTH_FAILED")

const (
	Vspk3V2PrefixLen             = 64
	Vspk3V2ChunkPlain            = 65536
	Vspk3V2PadQuantum            = 1024
	Vspk3V2TrailerLen            = 48
	Vspk3V2IntermediateRecordLen = Vspk3V2ChunkPlain + Vspk3V2TrailerLen
)

type ParamKind string

const (
	ParamInt  ParamKind = "int"
	ParamEnum ParamKind = "enum"
	ParamStr  ParamKind = "str"
	ParamBool ParamKind = "bool"
)

type ParamRule struct {
	Kind   ParamKind
	Min    int64
	Max    int64
	Values []string
}

type ActionRule struct {
	Domain  string
	Context string
	AssetID string
	Params  map[string]ParamRule
}

type Policy struct {
	Enabled   bool
	MasterKey [32]byte
	Actions   map[string]ActionRule
}

func (p *Policy) ValidateAction(name string, args map[string]any) (*ActionRule, error) {
	if !p.Enabled {
		return nil, errors.New("POLICY_DISABLED")
	}
	act, ok := p.Actions[name]
	if !ok {
		return nil, fmt.Errorf("UNKNOWN_ACTION:%s", name)
	}
	for k := range args {
		if _, exists := act.Params[k]; !exists {
			return nil, fmt.Errorf("UNKNOWN_PARAM:%s", k)
		}
	}
	for pName, rule := range act.Params {
		val, exists := args[pName]
		if !exists {
			return nil, fmt.Errorf("MISSING_PARAM:%s", pName)
		}
		switch rule.Kind {
		case ParamInt:
			iv, ok := val.(int64)
			if !ok {
				return nil, fmt.Errorf("BAD_PARAM_TYPE:%s", pName)
			}
			if iv < rule.Min || iv > rule.Max {
				return nil, fmt.Errorf("PARAM_OUT_OF_RANGE:%s", pName)
			}
		case ParamEnum:
			sv, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("BAD_PARAM_TYPE:%s", pName)
			}
			matched := false
			for _, allowed := range rule.Values {
				if allowed == sv {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("PARAM_OUT_OF_RANGE:%s", pName)
			}
		case ParamStr:
			sv, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("BAD_PARAM_TYPE:%s", pName)
			}
			n := int64(utf8.RuneCountInString(sv))
			if (rule.Min > 0 && n < rule.Min) || (rule.Max > 0 && n > rule.Max) {
				return nil, fmt.Errorf("PARAM_OUT_OF_RANGE:%s", pName)
			}
		case ParamBool:
			if _, ok := val.(bool); !ok {
				return nil, fmt.Errorf("BAD_PARAM_TYPE:%s", pName)
			}
		default:
			return nil, fmt.Errorf("UNSUPPORTED_PARAM_KIND:%s", pName)
		}
	}
	return &act, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

const (
	maxVspk3MetaLen = 4096
	maxVspk2DomLen  = 128
	maxVspk2CtxLen  = 256
)

func hasNul(s string) bool {
	return strings.IndexByte(s, 0) >= 0
}

func cStringChecked(s string, maxLen int) (*C.char, bool) {
	if len(s) > maxLen || hasNul(s) {
		return nil, false
	}
	return C.CString(s), true
}

func ptrOrNil(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

type streamBridge struct {
	r        io.Reader
	w        io.Writer
	eof      bool
	written  int64
	readErr  error
	writeErr error
	panicVal any
}

// ==================== VSPK3 v2 64-BIT STREAM (SINGLE-SOURCE RUST/RING FFI) ====================

// SealVspk3V2Stream stream-seals arbitrarily large data using constant ~134 KiB RAM
// via the single audited Rust `vs-vault` + `ring` C ABI (AES-256-GCM + Bellare-Hoang CMT-4).
// Metadata fields (`domain`, `assetID`, `context`) must be valid UTF-8 (<= 4096 bytes each; embedded NULs allowed).
// Consecutive `(0, nil)` reads from `r` are retried up to 100 times before returning `io.ErrNoProgress`.
func SealVspk3V2Stream(masterKey [32]byte, domain, assetID, context string, r io.Reader, w io.Writer) (int64, error) {
	defer zeroBytes(masterKey[:])
	if r == nil || w == nil {
		return 0, ErrVaultAuthFailed
	}
	if len(domain) > maxVspk3MetaLen || len(assetID) > maxVspk3MetaLen || len(context) > maxVspk3MetaLen {
		return 0, errors.New("INVALID_METADATA")
	}
	domB := []byte(domain)
	aidB := []byte(assetID)
	ctxB := []byte(context)

	st := &streamBridge{r: r, w: w}
	h := cgo.NewHandle(st)
	defer h.Delete()

	n := C.vs_seal_vspk3_v2_stream_cb_bytes(
		(*C.uint8_t)(unsafe.Pointer(&masterKey[0])),
		C.VS_ALG_AES256_GCM,
		ptrOrNil(domB),
		C.size_t(len(domB)),
		ptrOrNil(aidB),
		C.size_t(len(aidB)),
		ptrOrNil(ctxB),
		C.size_t(len(ctxB)),
		C.vs_read_cb(C.goVsReadCb),
		C.uintptr_t(h),
		C.vs_write_cb(C.vsWriteCbTrampoline),
		C.uintptr_t(h),
	)
	runtime.KeepAlive(&masterKey)
	runtime.KeepAlive(domB)
	runtime.KeepAlive(aidB)
	runtime.KeepAlive(ctxB)
	if st.panicVal != nil {
		panic(st.panicVal)
	}
	if n < 0 || st.writeErr != nil || st.readErr != nil {
		if st.writeErr != nil {
			return st.written, st.writeErr
		}
		if st.readErr != nil {
			return st.written, st.readErr
		}
		return st.written, ErrVaultAuthFailed
	}
	return int64(n), nil
}

// UnsealVspk3V2Stream stream-unseals a VSPK3 v2 container in constant ~134 KiB RAM
// via the single audited Rust `vs-vault` + `ring` C ABI with unified ErrVaultAuthFailed errors.
// Note: authenticated 64 KiB prefix chunks are written incrementally to `w`; callers must
// discard or truncate any partial output written to `w` if an error is returned.
// Output writer errors (`w.Write`) and transport read errors (`r.Read` other than `io.EOF`)
// are returned directly so callers can distinguish I/O failures from tampered vault data.
func UnsealVspk3V2Stream(masterKey [32]byte, domain, assetID, context string, r io.Reader, w io.Writer) (int64, error) {
	defer zeroBytes(masterKey[:])
	if r == nil || w == nil {
		return 0, ErrVaultAuthFailed
	}
	if len(domain) > maxVspk3MetaLen || len(assetID) > maxVspk3MetaLen || len(context) > maxVspk3MetaLen {
		return 0, ErrVaultAuthFailed
	}
	domB := []byte(domain)
	aidB := []byte(assetID)
	ctxB := []byte(context)

	st := &streamBridge{r: r, w: w}
	h := cgo.NewHandle(st)
	defer h.Delete()

	n := C.vs_unseal_vspk3_v2_stream_cb_bytes(
		(*C.uint8_t)(unsafe.Pointer(&masterKey[0])),
		C.VS_ALG_AES256_GCM,
		ptrOrNil(domB),
		C.size_t(len(domB)),
		ptrOrNil(aidB),
		C.size_t(len(aidB)),
		ptrOrNil(ctxB),
		C.size_t(len(ctxB)),
		C.vs_read_cb(C.goVsReadCb),
		C.uintptr_t(h),
		C.vs_write_cb(C.vsWriteCbTrampoline),
		C.uintptr_t(h),
	)
	runtime.KeepAlive(&masterKey)
	runtime.KeepAlive(domB)
	runtime.KeepAlive(aidB)
	runtime.KeepAlive(ctxB)
	if st.panicVal != nil {
		panic(st.panicVal)
	}
	if st.writeErr != nil {
		return 0, st.writeErr
	}
	if st.readErr != nil {
		return 0, st.readErr
	}
	if n < 0 {
		return 0, ErrVaultAuthFailed
	}
	return int64(n), nil
}

// SealVspk3V2 is the convenience in-memory wrapper around SealVspk3V2Stream.
func SealVspk3V2(masterKey [32]byte, domain, assetID, context string, plaintext []byte) ([]byte, error) {
	defer zeroBytes(masterKey[:])
	var out bytes.Buffer
	if _, err := SealVspk3V2Stream(masterKey, domain, assetID, context, bytes.NewReader(plaintext), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// UnsealVspk3V2 is the convenience in-memory wrapper around UnsealVspk3V2Stream.
func UnsealVspk3V2(masterKey [32]byte, domain, assetID, context string, container []byte) ([]byte, error) {
	defer zeroBytes(masterKey[:])
	var out bytes.Buffer
	if _, err := UnsealVspk3V2Stream(masterKey, domain, assetID, context, bytes.NewReader(container), &out); err != nil {
		zeroBytes(out.Bytes())
		return nil, ErrVaultAuthFailed
	}
	return out.Bytes(), nil
}

// UnsealActionVspk3V2 enforces policy validation before streaming VSPK3 v2 unseal.
func (p *Policy) UnsealActionVspk3V2(action string, args map[string]any, assetID string, r io.Reader, w io.Writer) (int64, error) {
	act, err := p.ValidateAction(action, args)
	if err != nil {
		return 0, err
	}
	if act.AssetID != "" && assetID != act.AssetID {
		return 0, ErrVaultAuthFailed
	}
	return UnsealVspk3V2Stream(p.MasterKey, act.Domain, assetID, act.Context, r, w)
}

// ==================== LEGACY VSPK2 / VSPK3 v1 & PRIMITIVE BRIDGE (RUST/RING FFI) ====================

func chacha20Poly1305Open(key [32]byte, nonce [12]byte, aad, ct, tag []byte) ([]byte, error) {
	defer zeroBytes(key[:])
	if len(tag) != 16 {
		return nil, ErrVaultAuthFailed
	}
	out := make([]byte, len(ct))
	rc := C.vs_chacha20_poly1305_open(
		(*C.uint8_t)(unsafe.Pointer(&key[0])),
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		ptrOrNil(aad),
		C.size_t(len(aad)),
		ptrOrNil(ct),
		C.size_t(len(ct)),
		(*C.uint8_t)(unsafe.Pointer(&tag[0])),
		ptrOrNil(out),
	)
	runtime.KeepAlive(&key)
	runtime.KeepAlive(&nonce)
	runtime.KeepAlive(aad)
	runtime.KeepAlive(ct)
	runtime.KeepAlive(tag)
	runtime.KeepAlive(out)
	if rc != 0 {
		zeroBytes(out)
		return nil, ErrVaultAuthFailed
	}
	return out, nil
}

func (p *Policy) UnsealActionVspk2(action string, args map[string]any, vspk []byte) ([]byte, error) {
	act, err := p.ValidateAction(action, args)
	if err != nil {
		return nil, err
	}
	// Cheap pre-allocation header check (full validation & authentication happen in Rust).
	if len(vspk) < 40 || !bytes.Equal(vspk[:5], []byte("VSPK2")) || vspk[5] != 1 {
		return nil, ErrVaultAuthFailed
	}
	cDom, ok1 := cStringChecked(act.Domain, maxVspk2DomLen)
	cCtx, ok2 := cStringChecked(act.Context, maxVspk2CtxLen)
	if !ok1 || !ok2 {
		if cDom != nil {
			C.free(unsafe.Pointer(cDom))
		}
		if cCtx != nil {
			C.free(unsafe.Pointer(cCtx))
		}
		return nil, ErrVaultAuthFailed
	}
	defer C.free(unsafe.Pointer(cDom))
	defer C.free(unsafe.Pointer(cCtx))

	keyCopy := p.MasterKey
	defer zeroBytes(keyCopy[:])
	out := make([]byte, len(vspk))

	var n C.int
	if act.AssetID != "" {
		cAid, ok3 := cStringChecked(act.AssetID, maxVspk2DomLen)
		if !ok3 {
			return nil, ErrVaultAuthFailed
		}
		defer C.free(unsafe.Pointer(cAid))
		n = C.vs_unseal_vspk2_for_asset(
			(*C.uint8_t)(unsafe.Pointer(&keyCopy[0])),
			cDom,
			cAid,
			cCtx,
			ptrOrNil(vspk),
			C.size_t(len(vspk)),
			ptrOrNil(out),
			C.size_t(len(out)),
		)
	} else {
		n = C.vs_unseal_vspk2(
			(*C.uint8_t)(unsafe.Pointer(&keyCopy[0])),
			cDom,
			cCtx,
			ptrOrNil(vspk),
			C.size_t(len(vspk)),
			ptrOrNil(out),
			C.size_t(len(out)),
		)
	}
	runtime.KeepAlive(&keyCopy)
	runtime.KeepAlive(vspk)
	runtime.KeepAlive(out)
	if n < 0 || int(n) > len(out) {
		zeroBytes(out)
		return nil, ErrVaultAuthFailed
	}
	res := make([]byte, int(n))
	copy(res, out[:int(n)])
	zeroBytes(out)
	return res, nil
}

func (p *Policy) UnsealActionVspk3(action string, args map[string]any, assetID string, vspk []byte) ([]byte, error) {
	act, err := p.ValidateAction(action, args)
	if err != nil {
		return nil, err
	}
	if act.AssetID != "" && assetID != act.AssetID {
		return nil, ErrVaultAuthFailed
	}
	if len(vspk) < 92+1024 || len(act.Domain) > maxVspk3MetaLen || len(assetID) > maxVspk3MetaLen || len(act.Context) > maxVspk3MetaLen {
		return nil, ErrVaultAuthFailed
	}
	domB := []byte(act.Domain)
	aidB := []byte(assetID)
	ctxB := []byte(act.Context)

	keyCopy := p.MasterKey
	defer zeroBytes(keyCopy[:])
	out := make([]byte, len(vspk))

	n := C.vs_unseal_vspk3_bytes(
		(*C.uint8_t)(unsafe.Pointer(&keyCopy[0])),
		ptrOrNil(domB),
		C.size_t(len(domB)),
		ptrOrNil(aidB),
		C.size_t(len(aidB)),
		ptrOrNil(ctxB),
		C.size_t(len(ctxB)),
		ptrOrNil(vspk),
		C.size_t(len(vspk)),
		ptrOrNil(out),
		C.size_t(len(out)),
	)
	runtime.KeepAlive(&keyCopy)
	runtime.KeepAlive(domB)
	runtime.KeepAlive(aidB)
	runtime.KeepAlive(ctxB)
	runtime.KeepAlive(vspk)
	runtime.KeepAlive(out)
	if n < 0 || int(n) > len(out) {
		zeroBytes(out)
		return nil, ErrVaultAuthFailed
	}
	res := make([]byte, int(n))
	copy(res, out[:int(n)])
	zeroBytes(out)
	return res, nil
}
