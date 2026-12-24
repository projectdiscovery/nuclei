//go:build windows

package global

import (
	"net"
	"syscall"
	"unsafe"
)

// reportPortUnreachable turns ICMP port unreachable reporting back on for a
// UDP socket. Go disables it on Windows (SIO_UDP_CONNRESET), so a closed port
// would look the same as one that does not answer.
func reportPortUnreachable(conn net.Conn) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	err = raw.Control(func(fd uintptr) {
		flag := uint32(1)
		ret := uint32(0)
		ioctlErr = syscall.WSAIoctl(syscall.Handle(fd), syscall.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&flag)), uint32(unsafe.Sizeof(flag)), nil, 0, &ret, nil, 0)
	})
	if err != nil {
		return err
	}
	return ioctlErr
}
