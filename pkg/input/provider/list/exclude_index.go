package list

import (
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	urlutil "github.com/projectdiscovery/utils/url"
)

// excludeIndex answers "does this stored input fall under -exclude-targets"
// for a whole exclusion list at once.
//
// Every value is indexed by the host, address or network it names, so one pass
// over the stored inputs matches them all. Walking the exclusion list for every
// stored input instead makes the work the product of the two lists: an
// exclusion list of a few thousand entries against a crawl of a million inputs
// ran for hours.
type excludeIndex struct {
	// hosts holds the excluded hostnames, each with the ports it is excluded
	// on. An excluded host also covers its subdomains, so the lookup walks the
	// labels of a host instead of looking it up whole.
	hosts map[string]*excludePorts
	ips   map[netip.Addr]*excludePorts
	// prefixes holds the excluded networks, from a value in CIDR form and from
	// the ranges of an ASN.
	prefixes []*net.IPNet
	// regexes holds the values that carry regex syntax and keep regex
	// semantics.
	regexes []*regexp.Regexp
}

// excludePorts is the set of ports a host or address is excluded on. any
// covers every port, which is what a value without a port means.
type excludePorts struct {
	any   bool
	ports map[string]struct{}
}

func (p *excludePorts) add(port string) {
	if port == "" {
		p.any = true
		return
	}
	if p.ports == nil {
		p.ports = make(map[string]struct{})
	}
	p.ports[port] = struct{}{}
}

func (p *excludePorts) covers(port string) bool {
	if p == nil {
		return false
	}
	if p.any {
		return true
	}
	_, ok := p.ports[port]
	return ok
}

func newExcludeIndex() *excludeIndex {
	return &excludeIndex{
		hosts: make(map[string]*excludePorts),
		ips:   make(map[netip.Addr]*excludePorts),
	}
}

// addValue parses one -exclude-targets value and records it.
func (x *excludeIndex) addValue(value string) {
	if _, ipnet, err := net.ParseCIDR(value); err == nil {
		x.prefixes = append(x.prefixes, ipnet)
		return
	}
	target, ok := parseExcludeTarget(value)
	if !ok {
		return
	}
	x.add(target)
}

// add records a parsed value.
func (x *excludeIndex) add(target excludeTarget) {
	switch {
	case target.regex != nil:
		x.regexes = append(x.regexes, target.regex)
	case target.ip != nil:
		addr, ok := netip.AddrFromSlice(target.ip)
		if !ok {
			return
		}
		x.ipPorts(addr.Unmap()).add(target.port)
	default:
		x.hostPorts(target.host).add(target.port)
	}
}

func (x *excludeIndex) hostPorts(host string) *excludePorts {
	ports := x.hosts[host]
	if ports == nil {
		ports = &excludePorts{}
		x.hosts[host] = ports
	}
	return ports
}

func (x *excludeIndex) ipPorts(addr netip.Addr) *excludePorts {
	ports := x.ips[addr]
	if ports == nil {
		ports = &excludePorts{}
		x.ips[addr] = ports
	}
	return ports
}

func (x *excludeIndex) empty() bool {
	return len(x.hosts) == 0 && len(x.ips) == 0 && len(x.prefixes) == 0 && len(x.regexes) == 0
}

// matchInput reports whether an input falls under the exclusion values, with
// the same host, port and pinned-address reading the stored entries are matched
// with.
func (x *excludeIndex) matchInput(metaInput *contextargs.MetaInput) bool {
	return x.matchStored(metaInput, metaInput)
}

// matchStored is matchInput for an entry held in the map. collapsed is the form
// the entry is keyed by and original the input as it was supplied, which the
// entry carries as its value. The key collapses a target: it lowercases the
// host and drops a default port. A regex value is matched against both readings
// of the Host, the collapsed one and the one supplied, so example\.com:443
// still matches https://example.com:443/path, while an anchored \.internal$
// still reaches https://api.internal:443/ and a lowercase pattern still reaches
// a host written in upper case. The host, the port and the pinned address keep
// the reading the collapsed form gives them.
func (x *excludeIndex) matchStored(collapsed, original *contextargs.MetaInput) bool {
	if x == nil || x.empty() || collapsed == nil {
		return false
	}
	parsed, err := urlutil.ParseURL(collapsed.Input, true)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		host = strings.ToLower(parsed.Host)
	}
	regexHosts := []string{parsed.Host}
	if original != nil && original.Input != "" && original.Input != collapsed.Input {
		if originalURL, err := urlutil.ParseURL(original.Input, true); err == nil && originalURL.Host != parsed.Host {
			regexHosts = append(regexHosts, originalURL.Host)
		}
	}

	return x.matches(host, effectivePort(parsed), regexHosts, collapsed.CustomIP)
}

// matches reports whether a stored input falls under the exclusions. host is
// the input's hostname lowercased and without its trailing dot, port the port
// the input effectively uses, hostWithPort both readings of its Host, which
// regex values match against, and customIP the address the input is pinned to,
// if any.
func (x *excludeIndex) matches(host, port string, hostWithPort []string, customIP string) bool {
	for _, pattern := range x.regexes {
		for _, candidate := range hostWithPort {
			if candidate != "" && pattern.MatchString(candidate) {
				return true
			}
		}
	}
	// an excluded host covers its subdomains, so every label suffix is a
	// candidate name
	if len(x.hosts) > 0 {
		for name := host; name != ""; {
			if ports, ok := x.hosts[name]; ok && ports.covers(port) {
				return true
			}
			idx := strings.IndexByte(name, '.')
			if idx < 0 {
				break
			}
			name = name[idx+1:]
		}
	}
	addr, isIP := parseHostAddr(host)
	if len(x.prefixes) > 0 {
		if isIP && containsAddr(x.prefixes, addr) {
			return true
		}
		if customIP != "" {
			if pinned, err := netip.ParseAddr(customIP); err == nil && containsAddr(x.prefixes, pinned.Unmap()) {
				return true
			}
		}
	}
	if len(x.ips) > 0 {
		if isIP {
			if ports, ok := x.ips[addr]; ok && ports.covers(port) {
				return true
			}
		}
		// a target pinned to an address reaches that address even when its own
		// host is a name, and the exclusion's port applies to it as it does to
		// an address literal
		if customIP != "" {
			if pinned, err := netip.ParseAddr(customIP); err == nil {
				if ports, ok := x.ips[pinned.Unmap()]; ok && ports.covers(port) {
					return true
				}
			}
		}
	}
	return false
}

// parseHostAddr returns the address a host names, or false when it is not an
// address literal.
func parseHostAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func containsAddr(prefixes []*net.IPNet, addr netip.Addr) bool {
	ip := net.IP(addr.AsSlice())
	for _, ipnet := range prefixes {
		if ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

// effectivePort returns the port an input uses: the one written in it, or the
// default port of its scheme. A normalized target drops a default port, so a
// port-scoped exclusion has to compare against the effective one.
func effectivePort(parsed *urlutil.URL) string {
	if port := parsed.Port(); port != "" {
		return port
	}
	// The index stores a default port for a value written with a scheme, so an
	// input has to be read the same way: an exclusion written ws://example.com
	// holds 80, and an input written the same way has to answer 80 as well.
	switch strings.ToLower(parsed.Scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	return ""
}
