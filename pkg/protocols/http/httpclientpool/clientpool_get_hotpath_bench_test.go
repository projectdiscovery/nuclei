package httpclientpool

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// BenchmarkGetCacheHit measures the per-request cost of looking up the client a
// request already has: nuclei calls Get once for every request it sends, so
// everything spent here is paid on every request in a scan.
func BenchmarkGetCacheHit(b *testing.B) {
	opts := types.DefaultOptions()
	opts.SetExecutionID("bench-get-cache-hit")
	if err := protocolstate.Init(opts); err != nil {
		b.Fatal(err)
	}
	defer protocolstate.Close(opts.ExecutionId)

	cfg := &Configuration{Threads: 25, MaxRedirects: 10, Connection: &ConnectionConfiguration{}}
	// A template seals its configuration once its fields are final
	// (pkg/protocols/http/http.go, Request.Compile), which is the shape every
	// request of that template then looks the client up in.
	cfg.Seal()
	const host = "example.com:443"
	if _, err := Get(opts, cfg, host); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Get(opts, cfg, host); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkConfigurationHash measures building the pooling key from scratch,
// which is what a lookup costs when the configuration is not sealed.
func BenchmarkConfigurationHash(b *testing.B) {
	cfg := &Configuration{Threads: 25, MaxRedirects: 10, Connection: &ConnectionConfiguration{DisableKeepAlive: true}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cfg.hash()
	}
}
