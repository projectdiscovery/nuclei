package protocolstate

import (
	"sync"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"
)

type Dialers struct {
	Fastdialer *fastdialer.Dialer
	// HTTPProxyTunnelFastdialer reaches targets through the http -proxy with
	// CONNECT. It is nil unless an http proxy is in use.
	HTTPProxyTunnelFastdialer  *fastdialer.Dialer
	RawHTTPClient              *rawhttp.Client
	DefaultHTTPClient          *retryablehttp.Client
	HTTPClientPool             *HTTPPool
	PerHostRateLimitPool       any // *hostratelimit.PerHostRateLimitPool
	HTTPToHTTPSPortTracker     any // *httpclientpool.HTTPToHTTPSPortTracker
	SharedResponses            any // *httpclientpool.sharedResponses
	HTTPDesyncHosts            *ExpiringSet
	NetworkPolicy              *networkpolicy.NetworkPolicy
	LocalFileAccessAllowed     bool
	RestrictLocalNetworkAccess bool
	ExcludeTargets             []string
	// ExcludedTargets is ExcludeTargets in canonical form, built once when the
	// dialers are created. Every host check consults it, so the list is not
	// canonicalized again per check.
	ExcludedTargets map[string]struct{}
	// SocksProxy reports whether TCP connections go through a SOCKS proxy.
	// Raw sockets that cannot use it (e.g. javascript UDP sockets) refuse
	// to open instead of bypassing it.
	SocksProxy bool
	// SNIName is the scan's SNI override, empty when the scan has none. The
	// dialer keeps its options unexported, so a protocol that completes its own
	// TLS handshake reads the name here to offer the same one the dialer would.
	SNIName string

	sync.Mutex
}
