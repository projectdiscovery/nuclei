//go:build !windows

package global

import "net"

// reportPortUnreachable is a no-op: other systems report ICMP port
// unreachable on a connected UDP socket by default.
func reportPortUnreachable(net.Conn) error { return nil }
