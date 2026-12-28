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

// A doubled root slash is not the root path: http://host// and http://host/
// must stay distinct, as they were before trailing slashes were trimmed. The
// root itself is the empty path, so http://host/ folds onto http://host.
func TestURLKeepsDoubledRootSlashDistinct(t *testing.T) {
	require.Equal(t, "http://acme.test//", URL("http://acme.test//"))
	require.Equal(t, "http://acme.test", URL("http://acme.test/"))
	require.Equal(t, "http://acme.test", URL("http://acme.test"))
}
