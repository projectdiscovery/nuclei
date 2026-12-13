package httpclientpool

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestConfigurationSealKeepsTheKey pins that sealing a configuration records the
// same key Hash() builds from its fields.
func TestConfigurationSealKeepsTheKey(t *testing.T) {
	cfg := &Configuration{
		Threads:               25,
		MaxRedirects:          10,
		RedirectFlow:          FollowSameHostRedirect,
		DisableCookie:         true,
		Connection:            &ConnectionConfiguration{DisableKeepAlive: true, CustomMaxTimeout: 3 * time.Second},
		ResponseHeaderTimeout: 5 * time.Second,
	}
	want := cfg.hash()
	require.Empty(t, cfg.sealedKey, "a fresh configuration is not sealed")

	cfg.Seal()
	require.Equal(t, want, cfg.Hash())
	require.Equal(t, want, cfg.Hash(), "a sealed configuration answers with the same key every time")
}

// TestConfigurationCloneIsNotSealed pins that a copy starts without the key of
// the configuration it came from. The copy exists to be changed, and a key
// carried over would pool two different clients under one entry.
func TestConfigurationCloneIsNotSealed(t *testing.T) {
	cfg := &Configuration{Threads: 25, Connection: &ConnectionConfiguration{}}
	cfg.Seal()
	require.NotEmpty(t, cfg.sealedKey)

	clone := cfg.Clone()
	require.Empty(t, clone.sealedKey, "the copy must build its own key")

	// The per-request timeout annotation changes ResponseHeaderTimeout on the
	// copy, and that change has to move the key.
	clone.ResponseHeaderTimeout = 7 * time.Second
	require.NotEqual(t, cfg.Hash(), clone.Hash(),
		"a copy that differs in ResponseHeaderTimeout must not share the original's key")
}

// TestGet_ConnectionDifferenceSeparatesClients pins the case that proves the key
// covers the connection: two configurations that differ only in Connection are
// two clients, not one cache entry.
func TestGet_ConnectionDifferenceSeparatesClients(t *testing.T) {
	opts := newTestOptions(t, "test-get-connection-difference")

	withoutConnection := &Configuration{Threads: 25}
	withConnection := &Configuration{Threads: 25, Connection: &ConnectionConfiguration{}}
	withoutConnection.Seal()
	withConnection.Seal()

	first, err := Get(opts, withoutConnection, "example.com")
	require.NoError(t, err)
	second, err := Get(opts, withConnection, "example.com")
	require.NoError(t, err)
	require.NotSame(t, first, second, "configurations that differ in Connection must not share a client")
}

// TestGet_ClonedConfigurationGetsItsOwnClient pins the per-request copy path in
// pkg/protocols/http/request.go: a sealed configuration, cloned and changed for
// one request, must not resolve to the client cached for the original.
func TestGet_ClonedConfigurationGetsItsOwnClient(t *testing.T) {
	opts := newTestOptions(t, "test-get-cloned-configuration")

	original := &Configuration{Threads: 25, Connection: &ConnectionConfiguration{}}
	original.Seal()

	base, err := Get(opts, original, "example.com")
	require.NoError(t, err)

	clone := original.Clone()
	clone.ResponseHeaderTimeout = 9 * time.Second
	changed, err := Get(opts, clone, "example.com")
	require.NoError(t, err)
	require.NotSame(t, base, changed, "a copy with a changed timeout must get its own client")

	// The clone keeps its own identity for later requests too.
	changedAgain, err := Get(opts, clone, "example.com")
	require.NoError(t, err)
	require.Same(t, changed, changedAgain)
}

// TestDesyncedHostKeyBareHost pins that a dial address or pool key needs no URL
// parsing to become a desync key, and that a full URL still resolves to the same
// key as the bare authority.
func TestDesyncedHostKeyBareHost(t *testing.T) {
	require.Equal(t, "example.com", desyncedHostKey("example.com"))
	require.Equal(t, "example.com", desyncedHostKey("example.com:443"))
	require.Equal(t, "example.com:8080", desyncedHostKey("example.com:8080"), "a non-default port is part of the host")
	require.Equal(t, "example.com", desyncedHostKey("https://example.com/path?q=1"))
	require.Equal(t, "example.com:443@203.0.113.7", desyncedHostKey("example.com:443@203.0.113.7"), "a pinned pool key stays one key")
	require.Equal(t, "", desyncedHostKey("   "))
}
