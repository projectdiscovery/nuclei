package network //nolint:testpackage // it uses the unexported request helpers of this package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"math"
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

// A size above maxReadSize has to come back as an error instead of allocating
// that many bytes or panicking on an out-of-range length, while the maximum
// itself is still accepted.
func TestConnReadNWithTimeoutLargeReadSize(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		_, _ = server.Write([]byte("x"))
	}()
	data, err := ConnReadNWithTimeout(client, maxReadSize, time.Second)
	require.NoError(t, err)
	require.Equal(t, "x", string(data))

	for _, n := range []int64{maxReadSize + 1, math.MaxInt64} {
		_, err := ConnReadNWithTimeout(client, n, 50*time.Millisecond)
		require.ErrorContains(t, err, "invalid read size")
	}
}
