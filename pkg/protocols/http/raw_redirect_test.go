package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// redirectServer answers /hop0 with a redirect to /hop1, /hop1 with a redirect
// to /hop2 and /hop2 with a body, and records every path it is asked for.
func redirectServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()

	var mu sync.Mutex
	var seen []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()

		switch r.URL.Path {
		case "/hop0":
			http.Redirect(w, r, "/hop1", http.StatusFound)
		case "/hop1":
			http.Redirect(w, r, "/hop2", http.StatusFound)
		case "/hop2":
			_, _ = fmt.Fprint(w, "end")
		default:
			_, _ = fmt.Fprint(w, "other")
		}
	}))
	t.Cleanup(server.Close)

	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), seen...)
	}
}

// runUnsafeRawRequest executes an unsafe raw request against server. options may
// set the global follow flags; the paths the server was asked for are read from
// the test's own server.
func runUnsafeRawRequest(t *testing.T, options *types.Options, request *Request, target string) {
	t.Helper()

	testutils.Init(options)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), target),
		make(output.InternalEvent), make(output.InternalEvent),
		func(*output.InternalWrappedEvent) {},
	)
	require.NoError(t, err)
}

// unsafeRawRequest builds a request whose raw block asks for /hop0.
func unsafeRawRequest(id string) *Request {
	return &Request{
		ID:     id,
		Raw:    []string{"GET /hop0 HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"},
		Unsafe: true,
	}
}

// TestUnsafeRawRequestHonoursTemplateMaxRedirects covers the per-request cap:
// with max-redirects: 1 the raw path must stop after one hop instead of using
// the shared client's default.
func TestUnsafeRawRequestHonoursTemplateMaxRedirects(t *testing.T) {
	server, seen := redirectServer(t)

	options := testutils.DefaultOptions.Copy()
	request := unsafeRawRequest("unsafe-max-redirects")
	request.Redirects = true
	request.MaxRedirects = 1

	runUnsafeRawRequest(t, options, request, server.URL)

	require.Len(t, seen(), 2, "one hop plus the first request")
}
