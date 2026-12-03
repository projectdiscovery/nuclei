package tmplexec

import (
	"testing"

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
