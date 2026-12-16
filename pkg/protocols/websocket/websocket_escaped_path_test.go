package websocket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A target path carries its own escapes, and %2F addresses a different resource
// than /. A template address without a path takes the target's path, so it has
// to take it raw: dialing /a/b instead of /a%2Fb sends the request to a resource
// the target never named. BaseURL and Input render the decoded path, so the
// rendered path matching the input still keeps the escapes.
func TestWebSocketInputEscapedPathIsDialed(t *testing.T) {
	paths := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case paths <- r.RequestURI:
		default:
		}
		conn, _, _, err := ws.HTTPUpgrader{}.Upgrade(r, w)
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			if _, op, err := wsutil.ReadClientData(conn); err == nil {
				_ = wsutil.WriteServerMessage(conn, op, []byte("ok"))
			}
		}()
	}))
	defer server.Close()

	address := strings.Replace(server.URL, "http://", "ws://", 1)
	input := address + "/a%2Fb"
	for _, tc := range []struct {
		name            string
		templateAddress string
	}{
		{"no path", address},
		{"base url", "{{BaseURL}}"},
		{"input", "{{Input}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			request := &Request{ID: "escaped-path-ws", Address: tc.templateAddress, Inputs: []*Input{{Data: "ping", Name: "first"}}}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "escaped-path-ws"})
			require.NoError(t, request.Compile(executerOpts))

			require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input), nil, nil, func(*output.InternalWrappedEvent) {}))
			require.Equal(t, "/a%2Fb", <-paths)
		})
	}
}

func TestResolveDialAddressEscapedInputPath(t *testing.T) {
	tests := []struct {
		name             string
		rendered         string
		inputEscapedPath string
		expected         string
	}{
		{"rendered BaseURL path keeps input escape", "ws://host/a/b", "/a%2Fb", "ws://host/a%2Fb"},
		{"rendered BaseURL path keeps query", "ws://host/a/b?x=1", "/a%2Fb", "ws://host/a%2Fb?x=1"},
		{"different template path preserved", "ws://host/ws", "/a%2Fb", "ws://host/ws"},
		{"no template path keeps input escape", "ws://host", "/a%2Fb", "ws://host/a%2Fb"},
		{"rendered escaped path preserved", "ws://host/a%2Fb", "/a%2Fb", "ws://host/a%2Fb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := resolveDialAddress(tt.rendered, tt.inputEscapedPath)
			require.NoError(t, err)
			require.Equal(t, tt.expected, result)
		})
	}
}

func TestResolveDialAddressInvalidInputEscape(t *testing.T) {
	_, err := resolveDialAddress("ws://host", "/a%zz")
	require.Error(t, err)
}
