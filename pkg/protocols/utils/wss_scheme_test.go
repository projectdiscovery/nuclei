package utils

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// wss is the TLS form of ws, so a wss URL without a port connects to 443,
// the same way an https URL does. Reporting 80 sends anyone reading the JSON
// output to the wrong port.
func TestWSSDefaultPortInJSONFields(t *testing.T) {
	fields := GetJsonFieldsFromURL("wss://example.com/socket")
	require.Equal(t, "wss", fields.Scheme)
	require.Equal(t, "example.com", fields.Host)
	require.Equal(t, "443", fields.Port)

	metaFields := GetJsonFieldsFromMetaInput(&contextargs.MetaInput{Input: "wss://example.com/socket"})
	require.Equal(t, "443", metaFields.Port)

	// an explicit port is kept as it is
	explicit := GetJsonFieldsFromURL("wss://example.com:8443/socket")
	require.Equal(t, "8443", explicit.Port)

	// ws stays on its plain port
	plain := GetJsonFieldsFromURL("ws://example.com/socket")
	require.Equal(t, "80", plain.Port)
}

// {{Path}} of a websocket target keeps its query string, because that is what
// the handshake needs. wss is the same protocol, so it has to behave the same.
func TestWSSPathKeepsQuery(t *testing.T) {
	plain := GenerateVariables("ws://127.0.0.1:40221/test?var=test", false, nil)
	require.Equal(t, "/test?var=test", plain["Path"])

	secure := GenerateVariables("wss://127.0.0.1:40221/test?var=test", false, nil)
	require.Equal(t, "/test?var=test", secure["Path"])
}
