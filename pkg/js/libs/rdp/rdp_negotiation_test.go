package rdp

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// confirm builds an X.224 Connection Confirm with an RDP_NEG_RSP or failure.
func confirm(negType byte, value uint32) []byte {
	out := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, negType, 0x00, 0x08, 0x00}
	return binary.LittleEndian.AppendUint32(out, value)
}

// answer runs testRDPProtocol against a server that replies with reply.
func answer(t *testing.T, protocol int, reply []byte) (bool, []byte) {
	t.Helper()
	cli, srv := net.Pipe()
	defer func() { _ = cli.Close() }()
	got := make(chan []byte, 1)
	go func() {
		defer func() { _ = srv.Close() }()
		req := make([]byte, 64)
		n, _ := srv.Read(req)
		got <- req[:n]
		_, _ = srv.Write(reply)
	}()
	ok, err := testRDPProtocol(cli, protocol)
	require.NoError(t, err)
	return ok, <-got
}

func TestTestRDPProtocolRequestsTheProtocolInTheNegotiationBlock(t *testing.T) {
	_, req := answer(t, 8, confirm(0x02, 8))
	require.Len(t, req, 19)
	require.Equal(t, byte(0x01), req[11], "RDP_NEG_REQ type")
	require.Equal(t, uint32(8), binary.LittleEndian.Uint32(req[15:19]), "requestedProtocols")
}

func TestTestRDPProtocolReadsTheSelectedProtocol(t *testing.T) {
	const failure = 0x03
	for _, tc := range []struct {
		name     string
		protocol int
		reply    []byte
		want     bool
	}{
		{"native accepted", 0, confirm(0x02, 0), true},
		{"native refused, SSL required", 0, confirm(failure, 1), false},
		{"SSL accepted", 1, confirm(0x02, 1), true},
		{"SSL refused", 1, confirm(failure, 2), false},
		{"CredSSP probe, server picks CredSSP", 3, confirm(0x02, 2), true},
		{"CredSSP probe, server falls back to SSL", 3, confirm(0x02, 1), false},
		{"early user auth accepted", 8, confirm(0x02, 8), true},
		{"early user auth, server picks CredSSP", 8, confirm(0x02, 2), false},
		{"RDSTLS accepted", 4, confirm(0x02, 4), true},
		{"not a connection confirm", 1, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), false},
		{"confirm without negotiation block is standard RDP", 0, []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}, true},
		{"confirm without negotiation block is not SSL", 1, []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, _ := answer(t, tc.protocol, tc.reply)
			require.Equal(t, tc.want, ok)
		})
	}
}

func TestTestRDPProtocolWaitsForTheWholeFrame(t *testing.T) {
	reply := confirm(0x03, 1) // RDP_NEG_FAILURE, SSL required
	for _, cut := range []int{5, 11, 15} {
		cli, srv := net.Pipe()
		go func() {
			defer func() { _ = srv.Close() }()
			req := make([]byte, 64)
			_, _ = srv.Read(req)
			_, _ = srv.Write(reply[:cut])
			time.Sleep(50 * time.Millisecond)
			_, _ = srv.Write(reply[cut:])
		}()
		ok, err := testRDPProtocol(cli, 0)
		_ = cli.Close()
		require.NoError(t, err)
		require.False(t, ok, "failure split after %d bytes must not count as native RDP", cut)
	}
}

func TestTestRDPProtocolRejectsATruncatedFrame(t *testing.T) {
	cli, srv := net.Pipe()
	defer func() { _ = cli.Close() }()
	go func() {
		req := make([]byte, 64)
		_, _ = srv.Read(req)
		_, _ = srv.Write(confirm(0x02, 0)[:15])
		_ = srv.Close()
	}()
	ok, err := testRDPProtocol(cli, 0)
	require.Error(t, err)
	require.False(t, ok)
}
