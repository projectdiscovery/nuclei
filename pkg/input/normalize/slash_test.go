package normalize

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// One trailing slash addresses the same resource as its absence, but a
// doubled trailing slash can route differently, so only one slash may go.
func TestURLTrimsOneTrailingSlash(t *testing.T) {
	require.Equal(t, "http://acme.test/page", URL("http://acme.test/page/"))
	require.NotEqual(t, URL("http://acme.test/page"), URL("http://acme.test/page//"))
	require.Equal(t, "http://acme.test/page/", URL("http://acme.test/page//"))
}
