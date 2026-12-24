//go:build dtls && windows

package transport

import (
	"syscall"

	"golang.org/x/sys/windows"
)

func setDTLSSocketBuffers(network, address string, conn syscall.RawConn) error {
	var socketErr error
	controlErr := conn.Control(func(fd uintptr) {
		if socketErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, udpSocketBufferSize); socketErr != nil {
			return
		}
		socketErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF, udpSocketBufferSize)
	})
	if controlErr != nil {
		return controlErr
	}
	return socketErr
}
