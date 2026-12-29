package component

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An apostrophe only ends an attribute the document put in single quotes.
// Escaping it in a double-quoted attribute hid the payload from the xss_context
// analyzer, which looks for the value the target reflects as it was sent.
func TestValueEscapeKeepsApostropheInDoubleQuotedAttribute(t *testing.T) {
	const payload = `' onfocus=alert(1) x='`

	double := NewValue(`<r id="x"><a>1</a></r>`)
	require.Equal(t, payload, double.Escape("r~-id", payload))

	single := NewValue(`<r id='x'><a>1</a></r>`)
	require.Equal(t, `&#39; onfocus=alert(1) x=&#39;`, single.Escape("r~-id", payload))
}
