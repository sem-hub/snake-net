//go:build dtls && (aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

package transport

import (
	"syscall"
)

func setDTLSSocketBuffers(network, address string, conn syscall.RawConn) error {
	var socketErr error
	controlErr := conn.Control(func(fd uintptr) {
		if socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, udpSocketBufferSize); socketErr != nil {
			return
		}
		socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, udpSocketBufferSize)
	})
	if controlErr != nil {
		return controlErr
	}
	return socketErr
}
