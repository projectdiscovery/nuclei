package websocket

import (
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// The upgrade request's headers are written by gobwas/ws through
// http.Header.Write, which turns a CR or an LF in a value into a space and drops
// a name it cannot write. A rendered header can carry data from the target (a
// previous response, the host, a payload), so a bad name or value would be
// silently dropped or rewritten rather than failing the request. Every header
// the protocol sends is composed and checked here, so a new caller cannot reach
// the dialer without the check.

// headerRenderer renders one template expression. The protocol passes its own
// renderer so header values see the same variables as the rest of the request.
type headerRenderer func(text string) (string, error)

// handshakeHeaders builds the header map of the upgrade request from the scan's
// global custom headers (-H) and the template's own headers. A name both set
// takes the global value, which is what the http protocol does: its
// setCustomHeaders runs after the template's headers are built and overwrites
// them. -H is new to this protocol, so it means here what it means there.
//
// Host is not part of the map: gobwas writes Host from the dial URL before the
// custom headers, so a Host left in the map sends two Host lines, which servers
// reject. It is returned as the dialer host instead. Sec-WebSocket-Protocol is
// negotiated through the dialer for a related reason (gobwas validates the
// protocol the server selects against Dialer.Protocols), so those values are
// returned separately as well. The names gobwas writes itself are not sent from
// the map either: see dialerWrittenHeaders.
func handshakeHeaders(globalHeaders []string, templateHeaders map[string]string, render headerRenderer) (http.Header, string, []string, error) {
	header := http.Header{}
	dialerHost := ""
	var subprotocols []string

	// the template's headers go in first, so the scan's own -H headers below can
	// override them. The exact "Host" spelling wins among the template keys, the
	// way HTTP treats the name case-insensitively.
	templateHostKey := hostHeaderKey(templateHeaders)

	for key, value := range templateHeaders {
		rendered, err := render(value)
		if err != nil {
			return nil, "", nil, err
		}
		switch {
		case strings.EqualFold(key, "Host"):
			// the template's own Host becomes the dialer host; other spellings of
			// the name are not sent
			if key == templateHostKey {
				if err := validateHandshakeHeaderValue("Host", rendered); err != nil {
					return nil, "", nil, err
				}
				dialerHost = rendered
			}
		case http.CanonicalHeaderKey(key) == "Sec-Websocket-Protocol":
			protocols, err := handshakeSubprotocols(rendered)
			if err != nil {
				return nil, "", nil, err
			}
			if len(protocols) > 0 {
				subprotocols = protocols
			}
		default:
			if isDialerWrittenHeader(key) {
				// Not sent, but a value the writer would have to reject is still a
				// mistake in the template: report it instead of dropping it.
				if err := validateHandshakeHeaderValue(key, rendered); err != nil {
					return nil, "", nil, err
				}
				continue
			}
			if err := setHandshakeHeader(header, key, rendered); err != nil {
				return nil, "", nil, err
			}
		}
	}

	for _, line := range globalHeaders {
		name, value, ok := splitCustomHeader(line)
		if !ok {
			continue
		}
		rendered, err := render(value)
		if err != nil {
			// a bad expression in a global -H line degrades to the literal value,
			// as it does for http.
			rendered = value
		}
		switch {
		case strings.EqualFold(name, "Host"):
			// a global Host replaces the template's, as it does for http
			if err := validateHandshakeHeaderValue("Host", rendered); err != nil {
				return nil, "", nil, err
			}
			dialerHost = rendered
		case http.CanonicalHeaderKey(name) == "Sec-Websocket-Protocol":
			protocols, err := handshakeSubprotocols(rendered)
			if err != nil {
				return nil, "", nil, err
			}
			subprotocols = protocols
		default:
			if isDialerWrittenHeader(name) {
				if err := validateHandshakeHeaderValue(name, rendered); err != nil {
					return nil, "", nil, err
				}
				continue
			}
			if err := setHandshakeHeader(header, name, rendered); err != nil {
				return nil, "", nil, err
			}
		}
	}

	return header, dialerHost, subprotocols, nil
}

// splitCustomHeader reads one global custom header, in the "Name: value" form
// the HTTP protocol accepts. A line without a colon or without a name is skipped,
// as the HTTP protocol and the headless engine skip it.
func splitCustomHeader(line string) (name, value string, ok bool) {
	name, value, found := strings.Cut(line, ":")
	if !found {
		return "", "", false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", false
	}
	return name, strings.TrimSpace(value), true
}

// dialerWrittenHeaders are the handshake headers gobwas writes itself. A value
// from -H or a template would either duplicate the line or contradict the one
// the dialer writes: a Python websockets server answers 426 to a hand-built
// Upgrade header, where the dialer's own is accepted. They are left out of the
// map rather than sent twice.
var dialerWrittenHeaders = map[string]struct{}{
	"Upgrade":               {},
	"Connection":            {},
	"Sec-Websocket-Key":     {},
	"Sec-Websocket-Version": {},
}

// isDialerWrittenHeader reports whether the dialer writes the named header
// itself.
func isDialerWrittenHeader(name string) bool {
	_, ok := dialerWrittenHeaders[http.CanonicalHeaderKey(name)]
	return ok
}

// setHandshakeHeader checks one rendered header and sets it on the handshake
// header map.
func setHandshakeHeader(header http.Header, name, value string) error {
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("websocket: header name %q is not a valid HTTP header name", name)
	}
	if err := validateHandshakeHeaderValue(http.CanonicalHeaderKey(name), value); err != nil {
		return err
	}
	header.Set(name, value)
	return nil
}

// validateHandshakeHeaderValue rejects a value that would end the written header
// line early or carry a byte HTTP does not allow in a field value.
func validateHandshakeHeaderValue(name, value string) error {
	if !httpguts.ValidHeaderFieldValue(value) {
		return fmt.Errorf("websocket: %s header value must not contain CR, LF or another control character", name)
	}
	return nil
}

// handshakeSubprotocols splits a rendered Sec-WebSocket-Protocol value. Each
// value is written into the handshake by gobwas/ws, so it is validated like any
// other header value; an invalid one fails the request instead of being dropped,
// which would negotiate nothing without saying so.
func handshakeSubprotocols(value string) ([]string, error) {
	var protocols []string
	for protocol := range strings.SplitSeq(value, ",") {
		trimmed := strings.TrimSpace(protocol)
		if trimmed == "" {
			continue
		}
		if err := validateHandshakeHeaderValue("Sec-WebSocket-Protocol", trimmed); err != nil {
			return nil, err
		}
		protocols = append(protocols, trimmed)
	}
	return protocols, nil
}
