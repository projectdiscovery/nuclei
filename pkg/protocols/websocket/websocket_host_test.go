package websocket

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A template Host header must reach the server as the one Host header of the
// upgrade request. gobwas writes Host from the dial URL first and the custom
// headers after, so a Host left in the custom header map sends two Host lines,
// which Go servers (and several proxies) reject with 400 before the upgrade.
func TestWebSocketTemplateHostHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "vhost.example" {
			http.Error(w, "wrong host "+r.Host, http.StatusBadRequest)
			return
		}
		upgrader := ws.HTTPUpgrader{}
		conn, _, _, err := upgrader.Upgrade(r, w)
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			for {
				_, op, err := wsutil.ReadClientData(conn)
				if err != nil {
					return
				}
				_ = wsutil.WriteServerMessage(conn, op, []byte("host-ok"))
			}
		}()
	}))
	defer server.Close()

	options := testutils.DefaultOptions
	testutils.Init(options)

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := &Request{
		ID:      "host-header-ws",
		Address: target,
		Headers: map[string]string{"Host": "vhost.example"},
		Inputs:  []*Input{{Data: "ping", Name: "first"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-websocket-host-header",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	require.NoError(t, request.Compile(executerOpts))

	var gotEvent output.InternalEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.NoError(t, err)
	require.NotEmpty(t, gotEvent)
	require.Contains(t, fmt.Sprintf("%v", gotEvent["response"]), "host-ok")
}

// hostHeaderKey matches the header name case-insensitively like HTTP does.
// The exact "Host" spelling wins; among other spellings the lowest key in
// byte order is used, so the choice does not depend on map iteration order.
func TestHostHeaderKey(t *testing.T) {
	require.Equal(t, "", hostHeaderKey(map[string]string{"Cookie": "a=b"}))
	require.Equal(t, "Host", hostHeaderKey(map[string]string{"Host": "a", "host": "b"}))
	require.Equal(t, "HOST", hostHeaderKey(map[string]string{"host": "b", "HOST": "c"}))
	require.Equal(t, "host", hostHeaderKey(map[string]string{"host": "b"}))
}

// The Host value is written into the handshake verbatim, so a CR or LF would
// smuggle extra handshake lines. It is rejected like a smuggled subprotocol.
func TestWebSocketHostHeaderRejectsCRLF(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	options := testutils.DefaultOptions
	testutils.Init(options)

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := &Request{
		ID:      "host-crlf-ws",
		Address: target,
		Headers: map[string]string{"Host": "vhost.example\r\nX-Injected: true"},
		Inputs:  []*Input{{Data: "ping", Name: "first"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-websocket-host-crlf",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	require.NoError(t, request.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {})
	require.Error(t, err)
	require.Contains(t, err.Error(), "control character")
}
