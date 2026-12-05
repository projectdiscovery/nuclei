package mqtt

import (
	"bytes"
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
