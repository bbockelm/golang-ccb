//go:build darwin

package jobproxy

import (
	"errors"
	"syscall"
	"unsafe"
)

// sandboxInit calls sandbox_init(3) with an SBPL profile, which applies to
// the whole process and cannot be lifted.
func sandboxInit(profile string) error {
	p, err := syscall.BytePtrFromString(profile)
	if err != nil {
		return err
	}
	var errbuf *byte
	r, _, _ := syscall_syscall(libc_sandbox_init_trampoline_addr,
		uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&errbuf)))
	if int32(r) == 0 {
		return nil
	}
	msg := "sandbox_init failed"
	if errbuf != nil {
		msg += ": " + cString(errbuf)
		_, _, _ = syscall_syscall(libc_sandbox_free_error_trampoline_addr, uintptr(unsafe.Pointer(errbuf)), 0, 0)
	}
	return errors.New(msg)
}

func cString(p *byte) string {
	var b []byte
	for i := uintptr(0); i < 4096; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

//go:linkname syscall_syscall syscall.syscall
func syscall_syscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

var (
	libc_sandbox_init_trampoline_addr       uintptr
	libc_sandbox_free_error_trampoline_addr uintptr
)

//go:cgo_import_dynamic libc_sandbox_init sandbox_init "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_sandbox_free_error sandbox_free_error "/usr/lib/libSystem.B.dylib"
