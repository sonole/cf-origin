//go:build linux || darwin

package sys

import (
	"os"
	"syscall"
	"unsafe"
)

// terminalWidth asks the terminal how many columns it has; 0 when the output is no terminal.
func terminalWidth() int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.Col)
}
