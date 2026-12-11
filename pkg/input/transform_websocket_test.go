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
		"127.0.0.1:8080":           "ws://127.0.0.1:8080",
		"example.com":              "ws://example.com",
		"http://example.com/a?b=c": "ws://example.com/a?b=c",
		"https://example.com/a":    "wss://example.com/a",
		"ws://example.com/socket":  "ws://example.com/socket",
		"wss://example.com/socket": "wss://example.com/socket",
	} {
		got := NewHelper().Transform(target, templateTypes.WebsocketProtocol)
		require.Equal(t, want, got, target)
	}
}
