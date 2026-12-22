package runner

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/core/techfilter"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/require"
)

// serveProduct answers every request on ln with the given Server header.
func serveProduct(t *testing.T, ln net.Listener, server string) {
	t.Helper()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", server)
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// One hostname pinned to two ips must be fingerprinted per ip, even when both
// serve the same port: the pinned client may not reuse a keep-alive connection
// to the other ip.
func TestPinnedFingerprintDoesNotReuseConnectionOfAnotherIP(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(first.Addr().String())
	require.NoError(t, err)
	second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", port))
	if err != nil {
		_ = first.Close()
		t.Skipf("second loopback address unavailable: %v", err)
	}
	serveProduct(t, first, "nginx")
	serveProduct(t, second, "Apache")

	opts := types.DefaultOptions()
	opts.SetExecutionID("test-pinned-fingerprint")
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	_, pinned, err := techFilterClients(opts)
	require.NoError(t, err)
	wapp, err := wappalyzer.New()
	require.NoError(t, err)

	url := "http://pinned.test:" + port
	fingerprint := func(ip string) techfilter.HostProfile {
		ctx := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: url, CustomIP: ip})
		return fingerprintTarget(ctx, wapp, pinned, url, nil)
	}
	apache := &templates.Template{ID: "apache", Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"apache-http-server"}}}}

	onNginx := fingerprint("127.0.0.1")
	onApache := fingerprint("127.0.0.2")
	require.False(t, techfilter.Allow(onNginx, apache), "the first ip serves nginx")
	require.True(t, techfilter.Allow(onApache, apache), "the second ip serves Apache and keeps its own result")
}
