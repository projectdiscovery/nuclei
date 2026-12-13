package compiler

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// startOracleListener answers every TNS connect with a refuse packet carrying vsnnum,
// as an Oracle listener does for an unknown service.
func startOracleListener(t *testing.T, vsnnum string) int {
	t.Helper()
	data := []byte("(DESCRIPTION=(TMP=)(VSNNUM=" + vsnnum + ")(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))")
	refuse := make([]byte, 12, 12+len(data))
	binary.BigEndian.PutUint16(refuse[0:], uint16(12+len(data)))
	refuse[4] = 0x04 // refuse
	binary.BigEndian.PutUint16(refuse[10:], uint16(len(data)))
	refuse = append(refuse, data...)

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
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				header := make([]byte, 8)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				body := make([]byte, int(binary.BigEndian.Uint16(header))-len(header))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				_, _ = conn.Write(refuse)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// The oracle-detect and oracle-tns-listener templates call IsOracle on the module itself,
// and current listeners (18c and later, and 23ai with VSNNUM=0) must be detected.
func TestOracleModuleIsOracle(t *testing.T) {
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	for _, script := range []string{
		"let m = require('nuclei/oracle'); let response = m.IsOracle(Host, Port); Export(response);",
		"let m = require('nuclei/oracle'); let response = new m.OracleClient().IsOracle(Host, Port); Export(response);",
	} {
		for vsnnum, version := range map[string]string{
			"202375680": "Oracle TNS Listener Version:12.1.0.2.0",
			"318767104": "Oracle TNS Listener Version:19.0.0.0.0",
			"0":         "VSNNUM:0",
		} {
			t.Run(script+" VSNNUM="+vsnnum, func(t *testing.T) {
				port := startOracleListener(t, vsnnum)

				compiled, err := SourceAutoMode(script, false)
				require.NoError(t, err)
				args := NewExecuteArgs()
				args.Args["Host"] = "127.0.0.1"
				args.Args["Port"] = port
				result, err := New().ExecuteWithOptions(t.Context(), compiled, args, &ExecuteOptions{
					ExecutionId:     executionID,
					Source:          &script,
					TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 20 * time.Second},
				})
				require.NoError(t, err)
				require.Equal(t, true, result["success"])
				require.Contains(t, result["response"], `"IsOracle": true`)
				require.Contains(t, result["response"], version)
			})
		}
	}
}
