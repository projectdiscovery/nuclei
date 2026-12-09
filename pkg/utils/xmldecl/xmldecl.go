// Package xmldecl tells whether a response body opens with an XML declaration.
package xmldecl

import "strings"

// leading is what a real response puts before the declaration: a UTF-8 byte
// order mark and blank space.
const leading = "\ufeff \t\r\n"

// Has reports whether body starts with an XML declaration, ignoring a leading
// byte order mark and whitespace.
func Has(body string) bool {
	return strings.HasPrefix(strings.TrimLeft(body, leading), "<?xml")
}
