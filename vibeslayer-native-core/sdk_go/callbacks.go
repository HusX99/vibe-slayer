package vibeslayer

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"errors"
	"io"
	"math"
	"runtime/cgo"
	"unsafe"
)

// maxConsecutiveEmptyReads matches Go stdlib io/bufio's retry ceiling before returning io.ErrNoProgress.
const maxConsecutiveEmptyReads = 100

var errNilPanic = errors.New("panic called with nil argument")

//export goVsReadCb
func goVsReadCb(ctx C.uintptr_t, buf *C.uint8_t, length C.size_t) (ret C.int64_t) {
	st := cgo.Handle(ctx).Value().(*streamBridge)
	normalReturn := false
	defer func() {
		r := recover()
		if r != nil || !normalReturn {
			if r == nil {
				st.panicVal = errNilPanic
			} else {
				st.panicVal = r
			}
			ret = -1
		}
	}()
	if st.readErr != nil || st.writeErr != nil {
		normalReturn = true
		return -1
	}
	if st.eof {
		normalReturn = true
		return 0
	}
	if length == 0 {
		normalReturn = true
		return 0
	}
	if buf == nil {
		st.readErr = io.ErrUnexpectedEOF
		normalReturn = true
		return -1
	}
	nReq := math.MaxInt
	if uint64(length) < uint64(math.MaxInt) {
		nReq = int(length)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), nReq)
	for tries := 0; tries < maxConsecutiveEmptyReads; tries++ {
		n, err := st.r.Read(dst)
		if n > 0 {
			if errors.Is(err, io.EOF) {
				st.eof = true
			} else if err != nil {
				st.readErr = err
			}
			normalReturn = true
			return C.int64_t(n)
		}
		if errors.Is(err, io.EOF) {
			st.eof = true
			normalReturn = true
			return 0
		}
		if err != nil {
			st.readErr = err
			normalReturn = true
			return -1
		}
	}
	st.readErr = io.ErrNoProgress
	normalReturn = true
	return -1
}

//export goVsWriteCb
func goVsWriteCb(ctx C.uintptr_t, buf *C.uint8_t, length C.size_t) (ret C.int64_t) {
	st := cgo.Handle(ctx).Value().(*streamBridge)
	normalReturn := false
	defer func() {
		r := recover()
		if r != nil || !normalReturn {
			if r == nil {
				st.panicVal = errNilPanic
			} else {
				st.panicVal = r
			}
			ret = -1
		}
	}()
	if st.writeErr != nil || st.readErr != nil {
		normalReturn = true
		return -1
	}
	if length == 0 {
		normalReturn = true
		return 0
	}
	if buf == nil {
		st.writeErr = io.ErrShortWrite
		normalReturn = true
		return -1
	}
	nReq := math.MaxInt
	if uint64(length) < uint64(math.MaxInt) {
		nReq = int(length)
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(buf)), nReq)
	n, err := st.w.Write(src)
	if n > 0 {
		st.written += int64(n)
	}
	if err != nil {
		st.writeErr = err
		normalReturn = true
		return -1
	}
	if n <= 0 || n > nReq {
		st.writeErr = io.ErrShortWrite
		normalReturn = true
		return -1
	}
	normalReturn = true
	return C.int64_t(n)
}
