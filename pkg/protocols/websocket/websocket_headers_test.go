package websocket

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// headerRecordingServer upgrades every request and reports the headers the
// server received before the upgrade.
func headerRecordingServer(t *testing.T) (*httptest.Server, chan http.Header) {
	t.Helper()

	seen := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		conn, _, _, err := ws.HTTPUpgrader{}.Upgrade(r, w)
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
				_ = wsutil.WriteServerMessage(conn, op, []byte("ok"))
			}
		}()
	}))
	t.Cleanup(server.Close)
	return server, seen
}

func headerRequest(t *testing.T, address string, headers map[string]string, customHeaders ...string) *Request {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.CustomHeaders = customHeaders
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{ID: "headers-ws", Address: address, Headers: headers, Inputs: []*Input{{Data: "ping", Name: "first"}}}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "headers-ws"})
	require.NoError(t, request.Compile(executerOpts))
	return request
}

// A rendered header value can carry data from the target. net/http's header
// writer, which gobwas/ws uses, replaces a CR or an LF in a value with a space,
// so the handshake goes out with a header nobody wrote and the request still
// reports success: the template cannot tell that its header was rewritten.
func TestWebSocketHeaderValueControlCharacterIsRejected(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"X-Test": "safe\r\nX-Injected: yes"})

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {})
	require.Error(t, err, "a header value with CR or LF must be rejected")
	require.Contains(t, err.Error(), "X-Test")

	select {
	case got := <-seen:
		require.Empty(t, got.Get("X-Test"), "the handshake carried a rewritten header")
	default:
	}
}

// A header the dialer writes itself is not sent from the map, but a value the
// writer would have to reject is still a mistake in the template: it fails the
// request instead of being dropped without a word.
func TestWebSocketDialerHeaderValueIsValidated(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"Upgrade": "websocket\r\nX-Injected: yes"})

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {})
	require.Error(t, err, "a dialer-owned header with CR or LF must be rejected")
	require.Contains(t, err.Error(), "Upgrade")

	select {
	case got := <-seen:
		require.Empty(t, got.Get("X-Injected"), "the handshake carried the injected header")
	default:
	}
}

// A header name with a control character does not even reach the server: the
// writer drops the whole header, again without an error anywhere.
func TestWebSocketHeaderNameControlCharacterIsRejected(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"X-Test\r\nX-Injected": "yes"})

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {})
	require.Error(t, err, "a header name with CR or LF must be rejected")

	select {
	case got := <-seen:
		require.Empty(t, got.Get("X-Test"), "the handshake carried the header")
		require.Empty(t, got.Get("X-Injected"), "the handshake carried the header")
	default:
	}
}

// Sec-WebSocket-Protocol values are written into the handshake as well, and an
// invalid one used to be dropped without a word: the server negotiated nothing
// and the request looked fine.
func TestWebSocketSubprotocolControlCharacterIsRejected(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"Sec-WebSocket-Protocol": "vite-hmr\r\nX-Injected: yes"})

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {})
	require.Error(t, err, "a subprotocol value with CR or LF must be rejected")

	select {
	case got := <-seen:
		require.Empty(t, got.Get("Sec-Websocket-Protocol"), "the handshake carried the subprotocol")
	default:
	}
}

// The scan's global custom headers are meant for every request, and the
// handshake is one. Where both set a name the global -H value wins, which is
// what the http protocol does with setCustomHeaders.
func TestWebSocketGlobalCustomHeadersReachHandshake(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"Authorization": "Bearer template"}, "Authorization: Bearer global", "X-Scan: 1")

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {}))

	got := <-seen
	require.Equal(t, "1", got.Get("X-Scan"), "a global custom header must reach the handshake")
	require.Equal(t, "Bearer global", got.Get("Authorization"), "-H wins over a template header of the same name, as it does for http")
}

// Header names are case-insensitive and a value may contain commas; a legal
// header must reach the server as it was written.
func TestWebSocketLegalHeadersReachHandshake(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address, map[string]string{"x-odd-case": "a,b"})

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {}))

	got := <-seen
	require.Equal(t, "a,b", got.Get("X-Odd-Case"))
}

// The handshake headers gobwas writes itself are not sent from the map: a value
// from -H or from a template would duplicate the line or contradict it, and a
// server that validates the handshake answers 426 instead of upgrading.
func TestWebSocketDialerHeadersAreNotOverridden(t *testing.T) {
	server, seen := headerRecordingServer(t)
	address := "ws" + server.URL[len("http"):]
	request := headerRequest(t, address,
		map[string]string{"Upgrade": "websocket", "Sec-WebSocket-Version": "8"},
		"Connection: close", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "X-Scan: 1")

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {}))

	got := <-seen
	// gobwas writes these four itself. A second line from -H or a template makes
	// the handshake contradict itself, which is what a strict server rejects.
	for _, name := range []string{"Upgrade", "Connection", "Sec-Websocket-Key", "Sec-Websocket-Version"} {
		require.Len(t, got.Values(name), 1, "%s must be written once, by the dialer", name)
	}
	require.Equal(t, "websocket", got.Get("Upgrade"), "the dialer's Upgrade is the one that is sent")
	require.NotEqual(t, "close", got.Get("Connection"), "-H must not add its own Connection")
	require.NotEqual(t, "8", got.Get("Sec-WebSocket-Version"), "-H must not add its own version")
	require.NotEqual(t, "dGhlIHNhbXBsZSBub25jZQ==", got.Get("Sec-WebSocket-Key"), "-H must not add its own key")
	require.Equal(t, "1", got.Get("X-Scan"), "the other custom headers still reach the handshake")
}

func TestSplitCustomHeader(t *testing.T) {
	tests := []struct {
		line, name, value string
		ok                bool
	}{
		{"Authorization: Bearer x", "Authorization", "Bearer x", true},
		{"  X-Scan :  1  ", "X-Scan", "1", true},
		{"X-Empty:", "X-Empty", "", true},
		{"no colon here", "", "", false},
		{": value without a name", "", "", false},
		{"", "", "", false},
	}
	for _, tt := range tests {
		name, value, ok := splitCustomHeader(tt.line)
		require.Equal(t, tt.ok, ok, tt.line)
		require.Equal(t, tt.name, name, tt.line)
		require.Equal(t, tt.value, value, tt.line)
	}
}

func TestSetHandshakeHeader(t *testing.T) {
	header := http.Header{}
	require.NoError(t, setHandshakeHeader(header, "x-lower-case", "a,b"))
	require.Equal(t, "a,b", header.Get("X-Lower-Case"))

	require.ErrorContains(t, setHandshakeHeader(http.Header{}, "X-Bad Name", "v"), "not a valid HTTP header name")
	require.ErrorContains(t, setHandshakeHeader(http.Header{}, "X-Bad\r\nName", "v"), "not a valid HTTP header name")
	require.ErrorContains(t, setHandshakeHeader(http.Header{}, "X-Test", "a\r\nb"), "control character")
	require.ErrorContains(t, setHandshakeHeader(http.Header{}, "X-Test", "a\x00b"), "control character")
}

func TestHandshakeHeadersGlobalRenderErrorKeepsLiteral(t *testing.T) {
	errBadExpression := errors.New("bad expression")
	fail := func(string) (string, error) { return "", errBadExpression }

	header, _, _, err := handshakeHeaders([]string{"Authorization: Bearer {{base64(token)}}"}, nil, fail)
	require.NoError(t, err, "a bad expression in a global header must not fail the request")
	require.Equal(t, "Bearer {{base64(token)}}", header.Get("Authorization"))

	_, _, _, err = handshakeHeaders(nil, map[string]string{"X-Template": "{{base64(token)}}"}, fail)
	require.ErrorIs(t, err, errBadExpression, "a bad expression in a template header still fails the request")
}

func TestHandshakeSubprotocols(t *testing.T) {
	protocols, err := handshakeSubprotocols(" vite-hmr , graphql-ws ")
	require.NoError(t, err)
	require.Equal(t, []string{"vite-hmr", "graphql-ws"}, protocols)

	protocols, err = handshakeSubprotocols(" , ")
	require.NoError(t, err)
	require.Empty(t, protocols)

	_, err = handshakeSubprotocols("vite-hmr\r\nX-Injected: yes")
	require.ErrorContains(t, err, "control character")
}
