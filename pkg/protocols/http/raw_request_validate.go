package http

import (
	"fmt"
	"strings"
)

// validateRawRequests rejects raw requests whose headers the sender would
// reject, so a template author hears about them at compile time instead of
// losing findings to a transport error in the middle of a scan.
func (request *Request) validateRawRequests() error {
	for i, raw := range request.Raw {
		if err := validateRawRequestHeaders(raw); err != nil {
			return fmt.Errorf("raw request %d: %w", i+1, err)
		}
	}
	return nil
}

// validateRawRequestHeaders checks the header block of one raw request: a name
// the sender rejects fails the whole request, and a Host set twice silently
// replaces the first one.
//
// The request line itself is left alone: it carries placeholders that may hold
// spaces, and a request the author broke there is reported by the builder.
func validateRawRequestHeaders(raw string) error {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")

	// A raw request may open with annotations (@once, @timeout, ...), so the
	// request line is the first line that is neither blank nor an annotation.
	requestLineIndex := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "@") {
			continue
		}
		requestLineIndex = i
		break
	}
	if requestLineIndex < 0 {
		return nil // nothing to check; the builder reports an empty request
	}

	hostSeen := false
	for _, line := range lines[requestLineIndex+1:] {
		if strings.TrimSpace(line) == "" {
			break // the headers end at the first blank line
		}
		// Annotations (@Host, @tls-sni, @timeout) are not headers, and a YAML
		// block keeps the indentation the author wrote, so leading whitespace is
		// not a header-name problem.
		line = strings.TrimLeft(line, " \t")
		if strings.HasPrefix(line, "@") {
			continue
		}
		name, _, found := strings.Cut(line, ":")
		if !found {
			return fmt.Errorf("header line %q has no colon, write \"Name: value\"", line)
		}
		if trimmed := strings.TrimRight(name, " \t"); trimmed != name {
			return fmt.Errorf("header name %q has trailing whitespace, write %q", name, trimmed+": ...")
		}
		if name == "" {
			return fmt.Errorf("header line %q has an empty name", line)
		}
		if !isHTTPToken(name) {
			return fmt.Errorf("header name %q contains a character that cannot appear in a header name", name)
		}
		if strings.EqualFold(name, "Host") {
			if hostSeen {
				return fmt.Errorf("raw request sets Host more than once")
			}
			hostSeen = true
		}
	}
	return nil
}

// isHTTPToken reports whether value is an RFC 7230 token, the character set a
// method and a header name are made of.
func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}
