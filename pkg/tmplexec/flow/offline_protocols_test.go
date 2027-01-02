package flow

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

type stubRequest struct {
	protocols.Request
	typ templateTypes.ProtocolType
}

func (s *stubRequest) Type() templateTypes.ProtocolType { return s.typ }

// In passive mode the http requests of a flow template have the offlinehttp
// type. All of them have to stay reachable as http(1), http(2), ...
func TestNewFlowExecutorKeepsEveryOfflineHTTPRequest(t *testing.T) {
	reqs := []protocols.Request{
		&stubRequest{typ: templateTypes.OfflineHTTPProtocol},
		&stubRequest{typ: templateTypes.OfflineHTTPProtocol},
		&stubRequest{typ: templateTypes.OfflineHTTPProtocol},
	}
	f, err := NewFlowExecutor(reqs, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Len(t, f.allProtocols[templateTypes.HTTPProtocol.String()], 3)
}
