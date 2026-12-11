package input

import (
	"testing"

	"github.com/stretchr/testify/require"

	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// TestTransformWebsocketDerivesScheme covers the target a websocket template is
// handed. A bare host or an http(s) URL used to transform to an empty string,
// so the template never ran and the scan still reported success.
func TestTransformWebsocketDerivesScheme(t *testing.T) {
	t.Parallel()

	for target, want := range map[string]string{
		"127.0.0.1:8080":                  "ws://127.0.0.1:8080",
		"example.com":                     "ws://example.com",
		"intranet":                        "ws://intranet",
		"::1":                             "ws://[::1]",
		"2001:db8::1":                     "ws://[2001:db8::1]",
		"[::1]":                           "ws://[::1]",
		"[::1]:8080":                      "ws://[::1]:8080",
		"http://example.com/a?b=c":        "ws://example.com/a?b=c",
		"https://example.com/a":           "wss://example.com/a",
		"http://example.com/a%2Fb?c=1":    "ws://example.com/a%2Fb?c=1",
		"https://example.com/a%2Fb?c=1":   "wss://example.com/a%2Fb?c=1",
		"HTTP://example.com/a%2Fb":        "ws://example.com/a%2Fb",
		"HTTPS://example.com/a%2Fb":       "wss://example.com/a%2Fb",
		"ws://example.com/socket":         "ws://example.com/socket",
		"wss://example.com/socket":        "wss://example.com/socket",
		"WS://example.com/a%2Fb":          "ws://example.com/a%2Fb",
		"WSS://example.com/a%2Fb":         "wss://example.com/a%2Fb",
		"ftp://example.com/a":             "",
		"":                                "",
		"   ":                             "",
		"\t\n":                            "",
	} {
		got := NewHelper().Transform(target, templateTypes.WebsocketProtocol)
		require.Equal(t, want, got, target)
	}
}
