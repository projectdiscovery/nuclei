package global

import (
	"errors"
	goruntime "runtime"
	"syscall"
)

// wsaeconnreset is what Windows reports on a connected UDP socket when the
// host answers with ICMP port unreachable (other systems report
// ECONNREFUSED).
const wsaeconnreset = syscall.Errno(10054)

// portUnreachable reports whether a UDP read or write failed because the
// destination port is closed.
func portUnreachable(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	return goruntime.GOOS == "windows" && errors.As(err, &errno) && errno == wsaeconnreset
}
