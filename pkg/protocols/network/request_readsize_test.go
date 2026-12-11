package network //nolint:testpackage // it uses the unexported request helpers of this package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A template's read-size is an unvalidated int, so a negative value other than
// -1 (read-all) reaches ConnReadNWithTimeout and the slice allocation panics,
// taking the whole scan down. It has to come back as an error instead.
func TestConnReadNWithTimeoutNegativeReadSize(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	_, err := ConnReadNWithTimeout(client, -2, time.Second)
	require.Error(t, err)
}
