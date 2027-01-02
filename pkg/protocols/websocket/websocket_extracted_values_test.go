package websocket

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestWebSocketInputUsesExtractedValue covers a conversation that answers the
// server with a value from its previous reply: an internal extractor reads it
// from one input's reply and a later input sends it. The value stays out of the
// finding's metadata.
func TestWebSocketInputUsesExtractedValue(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	received := make(chan string, 2)
	wsServer := testutils.NewWebsocketServer("", func(conn net.Conn) {
		for _, reply := range []string{"TOKEN=abc123", "GRANTED"} {
			msg, op, err := wsutil.ReadClientData(conn)
			if err != nil {
				return
			}
			received <- string(msg)
			_ = wsutil.WriteServerMessage(conn, op, []byte(reply))
		}
	}, func(origin string) bool { return true })
	defer wsServer.Close()

	target := strings.ReplaceAll(wsServer.URL, "http", "ws")
	request := &Request{
		Address: target,
		Inputs: []*Input{
			{Data: "HELLO", Name: "greet"},
			{Data: "USE {{token}}", Name: "second"},
		},
		Operators: operators.Operators{
			Extractors: []*extractors.Extractor{{
				Name:       "token",
				Part:       "greet",
				Internal:   true,
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"TOKEN=([a-z0-9]+)"},
				RegexGroup: 1,
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "websocket-extracted-value",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	var metadata map[string]interface{}
	require.NoError(t, request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		require.NotNil(t, event.OperatorsResult)
		metadata = event.OperatorsResult.PayloadValues
	}))

	require.Equal(t, "HELLO", <-received)
	require.Equal(t, "USE abc123", <-received)
	require.NotEmpty(t, metadata)
	require.NotContains(t, metadata, "token")
}
