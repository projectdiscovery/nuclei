package network

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestNetworkInputUsesExtractedValue covers a conversation that answers the
// server with a value from its previous reply: an internal extractor reads it
// from one input's reply and a later input sends it.
func TestNetworkInputUsesExtractedValue(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	received := make(chan string, 2)
	go func() {
		defer close(received)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		for _, reply := range []string{"TOKEN=abc123\n", "GRANTED\n"} {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			received <- line
			_, _ = conn.Write([]byte(reply))
		}
	}()

	request := &Request{
		ID:      "network-extracted-value",
		Address: []string{"{{Hostname}}"},
		Inputs: []*Input{
			{Data: "HELLO\n", Read: len("TOKEN=abc123\n"), Name: "greet"},
			{Data: "USE {{token}}\n"},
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
		ID:   "network-extracted-value",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), listener.Addr().String())
	require.NoError(t, request.ExecuteWithResults(ctxArgs, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, "HELLO\n", <-received)
	require.Equal(t, "USE abc123\n", <-received)
}
