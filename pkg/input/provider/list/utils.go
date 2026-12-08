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
// The fragment of an http(s) or ws(s) URL is never sent to a server. It stayed
// in {{BaseURL}} though, so "https://host/app#/login" built
// "https://host/app#/login/path" and the request went to "/app". It is dropped,
// which also lets "https://host/" and "https://host/#a" be one target.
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
		if !isLetter && (i == 0 || !(c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return input
		}
	}
	scheme = strings.ToLower(scheme)
	rest := input[idx:]
	switch scheme {
	case "http", "https", "ws", "wss":
		if hash := strings.IndexByte(rest, '#'); hash >= 0 {
			rest = rest[:hash]
		}
	}
	return scheme + rest
}
