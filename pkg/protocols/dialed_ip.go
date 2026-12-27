package protocols

import (
	"net"
)

// DialedIPGetter is the part of a dialer that records which address a host name
// was resolved to.
type DialedIPGetter interface {
	GetDialedIP(host string) string
}

// DialedIPOrRemoteAddr returns the address the dialer recorded for hostname, and
// falls back to the host part of the connection's remote address when it recorded
// none. A dialer an embedder builds without a dial history records nothing, so a
// result that read only the dialer carried an empty ip for a connection that had
// a perfectly good one.
func DialedIPOrRemoteAddr(dialer DialedIPGetter, hostname string, conn net.Conn) string {
	if dialer != nil {
		if ip := dialer.GetDialedIP(hostname); ip != "" {
			return ip
		}
	}
	if conn == nil {
		return ""
	}
	remote := conn.RemoteAddr()
	if remote == nil {
		return ""
	}
	if tcp, ok := remote.(*net.TCPAddr); ok {
		return tcp.IP.String()
	}
	if host, _, err := net.SplitHostPort(remote.String()); err == nil {
		return host
	}
	return ""
}
