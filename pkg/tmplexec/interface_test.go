package tmplexec

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/stretchr/testify/require"
)

func TestParseScanError(t *testing.T) {
	netErr := `Get "http://127.0.0.1:1/": read tcp 127.0.0.1:50000->127.0.0.1:1: read: connection reset by peer`
	// network errors are shortened to their cause
	require.Equal(t, "connection reset by peer", parseScanError(netErr, false))
	require.Equal(t, "EOF", parseScanError("ReadStatusLine: EOF", false))

	// a javascript error is the script's own message; cutting it at the last
	// colon would leave only "i/o timeout"
	jsErr := "bind to the endpoint mapper on port 135: received 0 of 16 bytes before the timeout (they are kept): read tcp 127.0.0.1:50000->127.0.0.1:135: i/o timeout"
	require.Equal(t, jsErr, parseScanError(jsErr, true))
	require.Equal(t, "i/o timeout", parseScanError(jsErr, false))
	require.Equal(t, "", parseScanError("", true))
}

// fakeRequest only reports its protocol type; every other method would
// panic, so the test cannot call one by accident.
type fakeRequest struct {
	protocols.Request
	kind types.ProtocolType
}

func (f fakeRequest) Type() types.ProtocolType { return f.kind }

// javascript errors keep their context in flow and multi-protocol templates
// too, where getTemplateType no longer says "javascript"
func TestHasJavascript(t *testing.T) {
	executer := func(kinds ...types.ProtocolType) *TemplateExecuter {
		e := &TemplateExecuter{}
		for _, kind := range kinds {
			e.requests = append(e.requests, fakeRequest{kind: kind})
		}
		return e
	}
	require.False(t, executer().hasJavascript())
	require.False(t, executer(types.HTTPProtocol).hasJavascript())
	require.False(t, executer(types.HTTPProtocol, types.DNSProtocol).hasJavascript())
	require.True(t, executer(types.JavascriptProtocol).hasJavascript())
	require.True(t, executer(types.HTTPProtocol, types.JavascriptProtocol).hasJavascript())
}
