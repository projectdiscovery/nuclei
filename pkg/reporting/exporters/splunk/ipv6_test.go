package splunk

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestExporterURLBracketsIPv6(t *testing.T) {
	opts := types.DefaultOptions()
	opts.SetExecutionID("splunk-ipv6-url")
	require.NoError(t, protocolstate.Init(opts))
	defer protocolstate.Close(opts.ExecutionId)

	tests := []struct {
		name string
		host string
		port int
		want string
	}{
		{"bare with port", "::1", 8088, "http://[::1]:8088/services/collector/event?"},
		{"bare without port", "2001:db8::1", 0, "http://[2001:db8::1]/services/collector/event?"},
		{"bracketed with port", "[::1]", 8088, "http://[::1]:8088/services/collector/event?"},
		{"bracketed without port", "[::1]", 0, "http://[::1]/services/collector/event?"},
		{"hostname", "splunk.example.com", 8088, "http://splunk.example.com:8088/services/collector/event?"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := New(&Options{Host: tt.host, Port: tt.port, Token: "t", IndexName: "nuclei", ExecutionId: opts.ExecutionId})
			require.NoError(t, err)
			require.Contains(t, e.url, tt.want)
		})
	}
}
