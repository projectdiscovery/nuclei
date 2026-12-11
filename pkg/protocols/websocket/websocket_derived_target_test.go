package websocket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gobwas/ws"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// TestWebSocketBareHostTargetReachesServer covers a websocket template against
// a bare-host target, the default way targets are passed. The target used to
// transform to an empty string, so the handshake never happened and the scan
// still reported success.
func TestWebSocketBareHostTargetReachesServer(t *testing.T) {
	var upgrades atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := ws.HTTPUpgrader{}
		conn, _, _, err := upgrader.Upgrade(r, w)
		if err != nil {
			return
		}
		upgrades.Add(1)
		_ = conn.Close()
	}))
	t.Cleanup(server.Close)

	bare := strings.TrimPrefix(server.URL, "http://")
	target := input.NewHelper().Transform(bare, templateTypes.WebsocketProtocol)
	require.NotEmpty(t, target, "a bare host must transform to a websocket target")

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ws-bare-host"})
	request := &Request{ID: "ws-bare-host", Address: "{{Scheme}}://{{Hostname}}", Inputs: []*Input{{Data: "ping", Name: "first"}}}
	require.NoError(t, request.Compile(executerOpts))

	_ = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), nil, nil, func(*output.InternalWrappedEvent) {})

	require.Equal(t, int32(1), upgrades.Load(), "the handshake must reach the server")
}

// TestWebSocketSingleLabelHostPreservesHostAndHostname ensures single-label
// hosts such as ws://intranet and ws://intranet/ws retain Host and {{Hostname}}
// during request execution.
func TestWebSocketSingleLabelHostPreservesHostAndHostname(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rawInput string
		wantPath string
	}{
		{name: "bare single-label host", rawInput: "intranet", wantPath: "/"},
		{name: "single-label host with path", rawInput: "ws://intranet/ws", wantPath: "/ws"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type captured struct {
				hostname string
				host     string
				path     string
			}
			capturedCh := make(chan captured, 1)
			var upgrades atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCh <- captured{
					hostname: r.Header.Get("X-Test-Hostname"),
					host:     r.Header.Get("X-Test-Host"),
					path:     r.URL.Path,
				}
				upgrader := ws.HTTPUpgrader{}
				conn, _, _, err := upgrader.Upgrade(r, w)
				if err != nil {
					return
				}
				upgrades.Add(1)
				_ = conn.Close()
			}))
			t.Cleanup(server.Close)

			target := input.NewHelper().Transform(tc.rawInput, templateTypes.WebsocketProtocol)
			require.NotEmpty(t, target)

			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ws-single-label"})
			request := &Request{
				ID:      "ws-single-label",
				Address: strings.Replace(server.URL, "http://", "ws://", 1),
				Headers: map[string]string{
					"X-Test-Hostname": "{{Hostname}}",
					"X-Test-Host":     "{{Host}}",
				},
				Inputs: []*Input{{Data: "ping", Name: "first"}},
			}
			require.NoError(t, request.Compile(executerOpts))

			_ = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), nil, nil, func(*output.InternalWrappedEvent) {})
			got := <-capturedCh
			require.Equal(t, int32(1), upgrades.Load(), "the handshake must reach the server")
			require.Equal(t, "intranet", got.hostname)
			require.Equal(t, "intranet", got.host)
			require.Equal(t, tc.wantPath, got.path)
		})
	}
}
