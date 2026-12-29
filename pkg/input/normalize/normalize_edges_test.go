package normalize

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A path that ends in more than one slash is not the same target as one that
// ends in a single slash: a server can serve "/a//" and "/a/" differently, and
// the input provider drops whatever collapses onto an entry it already holds.
func TestURLKeepsMoreThanOneTrailingSlash(t *testing.T) {
	require.Equal(t, "http://acme.test/a/", URL("http://acme.test/a//"))
	require.NotEqual(t, URL("http://acme.test/a/"), URL("http://acme.test/a//"),
		"a doubled trailing slash addresses a different path")
}

// ws and wss are the websocket forms of http and https and share their default
// ports, so a target written with the default port is the same target.
func TestURLDropsWebsocketDefaultPorts(t *testing.T) {
	require.Equal(t, URL("ws://acme.test/socket"), URL("ws://acme.test:80/socket"))
	require.Equal(t, URL("wss://acme.test/socket"), URL("wss://acme.test:443/socket"))
	// 443 is not the default for ws, so it stays part of the target
	require.NotEqual(t, URL("ws://acme.test/socket"), URL("ws://acme.test:443/socket"))
}

// A path made only of slashes must not collapse onto the root: "//" and "/"
// are different keys, and dropping one slash would make them collide. The root
// itself is the empty path (RFC 3986 6.2.3), so "/" folds onto the origin.
func TestURLKeepsSlashOnlyPathsDistinctFromRoot(t *testing.T) {
	require.Equal(t, "http://acme.test//", URL("http://acme.test//"))
	require.Equal(t, "http://acme.test", URL("http://acme.test/"))
	require.NotEqual(t, URL("http://acme.test//"), URL("http://acme.test/"))
}

// {{RootURL}} keeps an explicit ws:80 or wss:443, so the origin key must too.
func TestOriginKeepsWebsocketPortsExplicit(t *testing.T) {
	require.Equal(t, "ws://acme.test:80", Origin("ws://acme.test:80/a"))
	require.Equal(t, "wss://acme.test:443", Origin("wss://acme.test:443/a"))
	require.Equal(t, "http://acme.test", Origin("http://acme.test:80/a"))
	require.Equal(t, "https://acme.test", Origin("https://acme.test:443/a"))
}
