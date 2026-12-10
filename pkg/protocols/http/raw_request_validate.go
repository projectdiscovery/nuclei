package http

import (
	"fmt"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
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

// validateRawRequestHeaders checks the header block of one raw request: a header
// name the sender rejects fails the whole request.
//
// Three things are deliberately not errors. A duplicate Host is a valid probe
// for host header attacks. A header name or a whole header line that is still a
// complete placeholder ({{name}}, §part§) is resolved by the builder before the
// request is parsed, so only the rendered text can be judged. A line without a
// colon ends the header block, because a body can start there without a blank
// line in between.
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
		name, found := headerName(line)
		if !found {
			if isOnlyPlaceholder(line) {
				// A whole header line written as a placeholder becomes a header
				// once the builder renders it, and the literal lines after it are
				// still headers, so keep checking them.
				continue
			}
			if hasOpeningMarker(line) && !completePlaceholder(line) {
				// No colon outside a placeholder, and a marker that never closes:
				// the renderer leaves it as written and the sender drops the
				// request, so this is the compile-time report.
				return fmt.Errorf("header line %q has a placeholder that is never closed", line)
			}
			// A line without a colon ends the header block: some templates start
			// the body on the line after the last header, with no blank line in
			// between, and the parser and the sender own everything from here.
			break
		}
		if completePlaceholder(name) {
			// The name is a variable or a fuzz part, so the name the sender sees
			// is the rendered one; its syntax is checked there.
			continue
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
	}
	return nil
}

// headerName returns the header name of one raw header line: the text before
// the colon that ends the name. A colon inside a placeholder span is skipped,
// because a variable or a helper expression may contain one.
func headerName(line string) (string, bool) {
	var inBrace, inGeneral bool
	for i := 0; i < len(line); i++ {
		switch {
		case inBrace && strings.HasPrefix(line[i:], marker.ParenthesisClose):
			inBrace = false
			i++
		case inGeneral && strings.HasPrefix(line[i:], marker.General):
			inGeneral = false
		case !inBrace && !inGeneral && strings.HasPrefix(line[i:], marker.ParenthesisOpen):
			inBrace = true
			i++
		case !inBrace && !inGeneral && strings.HasPrefix(line[i:], marker.General):
			inGeneral = true
		case !inBrace && !inGeneral && line[i] == ':':
			return line[:i], true
		}
	}
	return "", false
}

// completePlaceholder reports whether text holds a whole placeholder span: an
// opening marker with its closing marker after it, which is what the builder
// fills in. A lone opening marker is not one; the renderer cannot fill it.
func completePlaceholder(text string) bool {
	if open := strings.Index(text, marker.ParenthesisOpen); open >= 0 {
		if strings.Contains(text[open+len(marker.ParenthesisOpen):], marker.ParenthesisClose) {
			return true
		}
	}
	if open := strings.Index(text, marker.General); open >= 0 {
		return strings.Contains(text[open+len(marker.General):], marker.General)
	}
	return false
}

// isOnlyPlaceholder reports whether the line is nothing but one placeholder,
// the shape a whole header line is written as.
func isOnlyPlaceholder(line string) bool {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < 2 {
		return false
	}
	braced := strings.HasPrefix(trimmed, marker.ParenthesisOpen) && strings.HasSuffix(trimmed, marker.ParenthesisClose)
	general := strings.HasPrefix(trimmed, marker.General) && strings.HasSuffix(trimmed, marker.General)
	return (braced || general) && completePlaceholder(trimmed)
}

// hasOpeningMarker reports whether text holds a placeholder marker at all,
// complete or not.
func hasOpeningMarker(text string) bool {
	return strings.Contains(text, marker.ParenthesisOpen) || strings.Contains(text, marker.General)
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
