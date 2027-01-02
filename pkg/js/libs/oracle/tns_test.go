package oracle

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestFormatVSNNUM(t *testing.T) {
	for vsnnum, want := range map[uint32]string{
		169869568: "10.2.0.1.0", // 0x0a200100
		186647552: "11.2.0.4.0", // 0x0b200400
		202375680: "12.1.0.2.0", // 0x0c100200
		301989888: "18.0.0.0.0", // 0x12000000
		318767104: "19.0.0.0.0", // 0x13000000
		352321536: "21.0.0.0.0", // 0x15000000
		0:         "",           // 23ai announces no version by default
	} {
		require.Equal(t, want, formatVSNNUM(vsnnum), "VSNNUM=%d", vsnnum)
	}
}

func tnsRefusePacket(vsnnum string) []byte {
	return tnsRefusePacketWithData("(DESCRIPTION=(TMP=)(VSNNUM=" + vsnnum + ")(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))")
}

func tnsRefusePacketWithData(refuseData string) []byte {
	data := []byte(refuseData)
	packet := make([]byte, 12, 12+len(data))
	binary.BigEndian.PutUint16(packet[0:], uint16(12+len(data)))
	packet[4] = tnsPacketRefuse
	packet[8] = 0x22 // refuse reason (user)
	binary.BigEndian.PutUint16(packet[10:], uint16(len(data)))
	return append(packet, data...)
}

// startTNSListener answers every TNS connect with the given packet.
func startTNSListener(t *testing.T, answer []byte, keepOpen bool) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				// outlive the probe's 5s timeout, so a silent peer is ended by the probe's
				// read timeout and not by this side closing the connection (EOF)
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := readTNSPacket(conn, tnsPacketConnect); err != nil {
					return
				}
				_, _ = conn.Write(answer)
				if keepOpen {
					// answer like a service that keeps the connection open after its reply
					_, _ = conn.Read(make([]byte, 1))
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestIsOracleDetectsListenersOfEveryVersion(t *testing.T) {
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	for _, tc := range []struct {
		vsnnum  string
		version string
	}{
		{"202375680", "12.1.0.2.0"},
		{"301989888", "18.0.0.0.0"},
		{"318767104", "19.0.0.0.0"},
		{"352321536", "21.0.0.0.0"},
		{"0", ""},
	} {
		t.Run("VSNNUM="+tc.vsnnum, func(t *testing.T) {
			port := startTNSListener(t, tnsRefusePacket(tc.vsnnum), false)

			resp, err := isOracle(context.Background(), executionID, "127.0.0.1", port)
			require.NoError(t, err)
			require.True(t, resp.IsOracle)
			require.Contains(t, resp.Banner, "VSNNUM:"+tc.vsnnum)
			require.Contains(t, resp.Banner, "ERROR_CODE:12514")
			if tc.version != "" {
				require.Contains(t, resp.Banner, fmt.Sprintf("Oracle TNS Listener Version:%s ", tc.version))
			} else {
				require.NotContains(t, resp.Banner, "Oracle TNS Listener Version")
			}
		})
	}
}

func TestIsOracleResendsConnectWhenAsked(t *testing.T) {
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	resend := make([]byte, tnsHeaderLen)
	binary.BigEndian.PutUint16(resend, tnsHeaderLen)
	resend[4] = tnsPacketResend

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// ask for the connect again, as a listener may, and refuse only the second one
		for _, answer := range [][]byte{resend, tnsRefusePacket("318767104")} {
			if _, err := readTNSPacket(conn, tnsPacketConnect); err != nil {
				return
			}
			if _, err := conn.Write(answer); err != nil {
				return
			}
		}
	}()

	resp, err := isOracle(context.Background(), executionID, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.True(t, resp.IsOracle)
	require.Contains(t, resp.Banner, "Oracle TNS Listener Version:19.0.0.0.0 ")
}

func TestIsOracleRejectsOtherServices(t *testing.T) {
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	for name, answer := range map[string][]byte{
		"http": []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
		"tns refuse without listener description": tnsRefusePacketWithData("(ERR=12514)"),
		"zero length header":                      make([]byte, tnsHeaderLen),
		"no answer":                               nil,
	} {
		for _, keepOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s keepOpen=%v", name, keepOpen), func(t *testing.T) {
				port := startTNSListener(t, answer, keepOpen)

				start := time.Now()
				resp, err := isOracle(context.Background(), executionID, "127.0.0.1", port)
				require.NoError(t, err)
				require.False(t, resp.IsOracle)
				require.Empty(t, resp.Banner)
				if len(answer) > 0 {
					require.Less(t, time.Since(start), 2*time.Second, "an answer that is not a listener refuse must be rejected without waiting for the timeout")
				}
			})
		}
	}
}
