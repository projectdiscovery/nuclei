package list

import "strings"

type ipOptions struct {
	ScanAllIPs bool
	IPV4       bool
	IPV6       bool
	Auto       bool // -iv omitted: one unpinned target unless -sa scans every address
}

// normalizeTargetURL returns a target in the form the protocols can use.
//
// The scheme of a URL is case-insensitive, but urlutil rejects "HTTP://host",
// so every request to it failed with "invalid scheme". The scheme is lowercased.
//
// The fragment is kept: headless templates navigate to it to render SPA
// routes, and distinct fragments are distinct targets. The http and websocket
// protocols strip it when they build a request URL from {{BaseURL}}.
//
// Inputs that are not a scheme://... URL (hosts, IPs, file paths, plain
// strings) are returned unchanged.
func normalizeTargetURL(input string) string {
	idx := strings.Index(input, "://")
	if idx <= 0 {
		return input
	}
	scheme := input[:idx]
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		isLetter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !isLetter && (i == 0 || (c < '0' || c > '9') && c != '+' && c != '-' && c != '.') {
			return input
		}
	}
	return strings.ToLower(scheme) + input[idx:]
}
