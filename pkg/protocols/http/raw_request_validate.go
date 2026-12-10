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

	// A marker the renderer cannot close is left as written. In a header value
	// that is literal text the sender carries, so it is not a defect; the line is
	// scanned again with that marker read as text, which keeps the headers after
	// it checked. A marker in a header name is the defect.
	literalLine, literalAt, literalMarker := -1, -1, ""
	for attempt := 0; attempt <= len(lines); attempt++ {
		unclosedLine, unclosedAt, unclosedMarker, err := scanHeaderBlock(lines, requestLineIndex, literalLine, literalAt, literalMarker)
		if unclosedLine < 0 {
			return err
		}
		literalLine, literalAt, literalMarker = unclosedLine, unclosedAt, unclosedMarker
	}
	return nil
}

// scanHeaderBlock checks the header lines that follow the request line and
// returns the defect it found. When the only defect is a marker in a value that
// never closes, it returns that marker's line, offset and kind instead, so the
// caller can read it as literal text and scan the block again.
func scanHeaderBlock(lines []string, requestLineIndex, literalLine, literalAt int, literalMarker string) (int, int, string, error) {
	// A placeholder expression may span source lines: the renderer searches the
	// whole request text for spans and the expression parser accepts newline
	// whitespace inside one, so a span that opens on a header line and closes on
	// a later one renders to a single line. openMarker is the close marker of a
	// span still open when a line ends, and openLine is the line it opened on.
	openMarker, openLine, openAt := "", -1, -1
	// openInValue records that the open span started in a header value, where a
	// marker that never closes is literal rather than a defect.
	openInValue := false
	var inQuote byte
	// deferred is set once the header block holds a whole-line placeholder: the
	// text it renders to decides where the headers end, and a value of "" ends
	// them, so the lines after it cannot be classified from the source.
	deferred := false

	for i := requestLineIndex + 1; i < len(lines); i++ {
		line := lines[i]
		if openMarker == "" && strings.TrimSpace(line) == "" {
			break // the headers end at the first blank line
		}
		if openMarker != "" {
			// This line continues a placeholder that opened on an earlier line.
			// What the line becomes is the rendered text, so it is not judged as
			// a literal header line.
			var at int
			openMarker, inQuote, at = advancePlaceholderSpan(line, openMarker, inQuote)
			if openMarker == "" {
				openLine, openAt, openInValue = -1, -1, false
			} else if at >= 0 {
				// A span that closed here and a new one that opened after it: the
				// new marker starts in a value position.
				openAt, openInValue = at, true
			}
			continue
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
				// once the builder renders it, and it can also render to a blank
				// line, which ends the header block and makes the lines after it
				// body. Which one it is depends on the value, so they are left to
				// the rendered request.
				deferred = true
				continue
			}
			if closeMarker, q, at := advancePlaceholderSpan(line, "", 0); closeMarker != "" {
				openMarker, inQuote, openLine, openAt, openInValue = closeMarker, q, i, at, false
				continue
			}
			// A line without a colon ends the header block: some templates start
			// the body on the line after the last header, with no blank line in
			// between, and the parser and the sender own everything from here.
			break
		}
		if deferred {
			// Whether this line is a header at all depends on a value only the
			// builder has, so a literal defect here is left to the rendered
			// request rather than rejecting a template that works today.
			continue
		}
		if !completePlaceholder(name) {
			if trimmed := strings.TrimRight(name, " \t"); trimmed != name {
				return -1, -1, "", fmt.Errorf("header name %q has trailing whitespace, write %q", name, trimmed+": ...")
			}
			if name == "" {
				return -1, -1, "", fmt.Errorf("header line %q has an empty name", line)
			}
			if !isHTTPToken(name) {
				return -1, -1, "", fmt.Errorf("header name %q contains a character that cannot appear in a header name", name)
			}
		}
		value := line[len(name)+1:]
		if i == literalLine && literalMarker != "" {
			// This marker is literal text, so it opens no span: drop the opener at
			// the recorded offset and scan the rest of the line.
			opener := marker.ParenthesisOpen
			if literalMarker == marker.General {
				opener = marker.General
			}
			if rel := literalAt - (len(name) + 1); rel >= 0 && rel < len(value) && strings.HasPrefix(value[rel:], opener) {
				value = value[:rel] + value[rel+len(opener):]
			}
		}
		if closeMarker, q, at := advancePlaceholderSpan(value, "", 0); closeMarker != "" {
			openMarker, inQuote, openLine, openAt, openInValue = closeMarker, q, i, len(name)+1+at, true
		}
	}
	if openMarker != "" {
		if openInValue {
			// The renderer leaves this marker as written, so the value carries it
			// literally and the sender sends the header.
			return openLine, openAt, openMarker, nil
		}
		// The renderer leaves a marker it cannot close as written and the sender
		// drops the request, so this is the compile-time report.
		return -1, -1, "", fmt.Errorf("header line %q has a placeholder that is never closed", strings.TrimLeft(lines[openLine], " \t"))
	}
	return -1, -1, "", nil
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

// advancePlaceholderSpan scans text starting from the given openMarker and
// quote state, returning the openMarker and quote state at the end of text.
// Quoted closing markers inside {{...}} expressions do not close the span.
func advancePlaceholderSpan(text, openMarker string, inQuote byte) (string, byte, int) {
	openedAt := -1
	escaped := false
	for i := 0; i < len(text); i++ {
		if openMarker == marker.ParenthesisClose {
			if inQuote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if text[i] == '\\' {
					escaped = true
					continue
				}
				if text[i] == inQuote {
					inQuote = 0
				}
				continue
			}
			if text[i] == '"' || text[i] == '\'' {
				inQuote = text[i]
				continue
			}
			if strings.HasPrefix(text[i:], marker.ParenthesisClose) {
				openMarker = ""
				i += len(marker.ParenthesisClose) - 1
			}
			continue
		}
		if openMarker == marker.General {
			if strings.HasPrefix(text[i:], marker.General) {
				openMarker = ""
				i += len(marker.General) - 1
			}
			continue
		}
		switch {
		case strings.HasPrefix(text[i:], marker.ParenthesisOpen):
			openMarker = marker.ParenthesisClose
			openedAt = i
			i += len(marker.ParenthesisOpen) - 1
		case strings.HasPrefix(text[i:], marker.General):
			openMarker = marker.General
			openedAt = i
			i += len(marker.General) - 1
		}
	}
	return openMarker, inQuote, openedAt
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
