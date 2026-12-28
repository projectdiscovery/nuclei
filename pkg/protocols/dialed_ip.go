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
//
// throughProxy says the connection may run through a proxy. A proxied connection's
// remote address is the proxy's, not the target's, so no fallback is taken then: an
// empty ip is better than the address of a machine the finding says nothing about.
// The callers can only report the proxies the scan is configured with, so a custom
// dialer that carries a proxy of its own is the one case that still takes the
// fallback; it is not visible from here.
func DialedIPOrRemoteAddr(dialer DialedIPGetter, hostname string, conn net.Conn, throughProxy bool) string {
	if dialer != nil {
		if ip := dialer.GetDialedIP(hostname); ip != "" {
			return ip
		}
	}
	if throughProxy || conn == nil {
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
