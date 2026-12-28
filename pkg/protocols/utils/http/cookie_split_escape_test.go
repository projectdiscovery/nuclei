package httputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A backslash escapes the character after it whether or not a quoted value is
// open. Reading the quote after a backslash as the start of a quoted value
// swallows the following separator, so the pairs of a header like
// `sid=ab\"cd; lang=en` are merged into one and the cookie after it is lost.
func TestSplitCookieHeaderEscapedQuoteOutsideQuotedValue(t *testing.T) {
	require.Equal(t,
		[]string{`sid=ab\"cd`, ` lang=en`},
		SplitCookieHeader(`sid=ab\"cd; lang=en`))
}

// The escape keeps working inside a quoted value: the quote it escapes does not
// close the value, so the separator stays inside it.
func TestSplitCookieHeaderEscapedQuoteInsideQuotedValue(t *testing.T) {
	require.Equal(t,
		[]string{`consent="a\"b;c"`, ` lang=en`},
		SplitCookieHeader(`consent="a\"b;c"; lang=en`))
}

// Balanced quotes around a value that holds a separator still keep it in one
// field.
func TestSplitCookieHeaderQuotedSeparator(t *testing.T) {
	require.Equal(t,
		[]string{`consent={"note":"a;b"}`, ` lang=en`},
		SplitCookieHeader(`consent={"note":"a;b"}; lang=en`))
}
