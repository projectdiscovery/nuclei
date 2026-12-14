package network //nolint:testpackage // it uses the unexported request helpers of this package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Compile rejects a read-size below -1, but ConnReadNWithTimeout is exported, so
// a negative size other than -1 (read all) has to come back as an error instead
// of panicking in the slice allocation.
func TestConnReadNWithTimeoutNegativeReadSize(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	_, err := ConnReadNWithTimeout(client, -2, time.Second)
	require.Error(t, err)
}
