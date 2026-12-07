package mqtt

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadPacketTruncatedBody(t *testing.T) {
	// the header announces 5 bytes but only 2 follow
	_, _, err := readPacket(bytes.NewReader([]byte{PacketPublish << 4, 0x05, 'a', 'b'}))
	require.ErrorIs(t, err, errBrokenStream)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	header, payload, err := readPacket(bytes.NewReader([]byte{PacketPublish << 4, 0x02, 'a', 'b'}))
	require.NoError(t, err)
	require.Equal(t, byte(PacketPublish<<4), header)
	require.Equal(t, []byte("ab"), payload)

	// an empty packet such as PINGRESP
	_, payload, err = readPacket(bytes.NewReader([]byte{PacketPingresp << 4, 0x00}))
	require.NoError(t, err)
	require.Empty(t, payload)
}

// fullBodyWithErrReader delivers the whole payload and then a terminal
// error, the way crypto/tls can return final application bytes together
// with an alert error from its read-ahead.
type fullBodyWithErrReader struct {
	data []byte
	err  error
}

func (r *fullBodyWithErrReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		// the final bytes and the terminal error arrive together
		return n, r.err
	}
	return n, nil
}

func TestReadPacketFullBodyWithReadError(t *testing.T) {
	errTLS := errors.New("tls: received unexpected alert")
	r := &fullBodyWithErrReader{data: []byte{PacketConnack << 4, 0x02, 0x00, 0x00}, err: errTLS}
	header, payload, err := readPacket(r)
	require.NoError(t, err, "a complete body must survive a terminal read error that follows it")
	require.Equal(t, byte(PacketConnack<<4), header)
	require.Equal(t, []byte{0x00, 0x00}, payload)

	// a short body with the same error is still a broken stream
	r2 := &fullBodyWithErrReader{data: []byte{PacketConnack << 4, 0x02, 0x00}, err: errTLS}
	_, _, err = readPacket(r2)
	require.ErrorIs(t, err, errBrokenStream)
}
