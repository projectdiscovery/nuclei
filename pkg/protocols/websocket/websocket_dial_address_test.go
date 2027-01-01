package websocket

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func TestWebSocketRejectsEmptyAndZeroDialPorts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		address string
		wantMsg string
	}{
		{
			name:    "empty port in dial URL",
			address: "ws://192.0.2.1:/",
			wantMsg: "empty port",
		},
		{
			name:    "explicit port zero in dial URL",
			address: "ws://192.0.2.1:0/",
			wantMsg: "port 0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			options := testutils.DefaultOptions
			testutils.Init(options)

			request := &Request{
				ID:      "dial-port-ws",
				Address: tt.address,
				Inputs:  []*Input{{Data: "ping", Name: "first"}},
			}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "testing-websocket-dial-port",
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			executerOpts.IsMultiProtocol = true
			require.NoError(t, request.Compile(executerOpts))

			ctxArgs := contextargs.NewWithInput(context.Background(), "ws://192.0.2.1/")
			err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {})
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.wantMsg)
		})
	}
}
