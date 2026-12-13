package kerberos

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
	"strings"
)

// TestSendTCPReadsSplitLengthHeader checks that sendTCP reads the whole
// 4-byte length prefix when the KDC sends it in more than one segment.
func TestSendTCPReadsSplitLengthHeader(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = listener.Close()
	}()

	reply := []byte("kerberos reply")
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() {
			_ = conn.Close()
		}()
		_ = conn.(*net.TCPConn).SetNoDelay(true)

		// Read the 4-byte request length and the request itself.
		header := make([]byte, 4)
		if _, err := io.ReadFull(conn, header); err != nil {
			done <- err
			return
		}
		request := make([]byte, binary.BigEndian.Uint32(header))
		if _, err := io.ReadFull(conn, request); err != nil {
			done <- err
			return
		}

		size := make([]byte, 4)
		binary.BigEndian.PutUint32(size, uint32(len(reply)))
		// Send the length prefix in two writes so the client sees a short read.
		if _, err := conn.Write(size[:2]); err != nil {
			done <- err
			return
		}
		time.Sleep(50 * time.Millisecond)
		if _, err := conn.Write(append(size[2:], reply...)); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	conn, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	got, err := sendTCP(conn, []byte("request"))
	require.NoError(t, err)
	require.Equal(t, reply, got)
	require.NoError(t, <-done)
}

func TestCheckKrbErrorFromJS(t *testing.T) {
	krbErr := messages.NewKRBError(krbtypes.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/ACME.COM"), "ACME.COM", 6, "client not found")
	encoded, err := krbErr.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	if err := rt.Set("CheckKrbError", CheckKrbError); err != nil {
		t.Fatal(err)
	}
	if err := rt.Set("krbError", encoded); err != nil {
		t.Fatal(err)
	}

	// bytes that are not a KRB-ERROR come back unchanged as a Uint8Array
	v, err := rt.RunString(`(function(){
		const out = CheckKrbError([1, 2, 3]);
		return [out instanceof Uint8Array, Array.from(out).join()].join('|');
	})()`)
	if err != nil || v.String() != "true|1,2,3" {
		t.Fatalf("CheckKrbError([1, 2, 3]) = %v, %v", v, err)
	}

	// a KRB-ERROR is thrown
	if _, err := rt.RunString(`CheckKrbError(krbError)`); err == nil || !strings.Contains(err.Error(), "KDC_ERR_C_PRINCIPAL_UNKNOWN") {
		t.Fatalf("CheckKrbError(krbError) error = %v; want KDC_ERR_C_PRINCIPAL_UNKNOWN", err)
	}
	if _, err := rt.RunString(`CheckKrbError([256])`); err == nil || !strings.Contains(err.Error(), "out of byte range") {
		t.Fatalf("CheckKrbError([256]) error = %v; want out of byte range", err)
	}
}

// TestSendTCPRejectsOversizedResponse checks that a length prefix far above
// any real KDC reply is refused instead of being allocated.
func TestSendTCPRejectsOversizedResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = listener.Close()
	}()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
		}()
		header := make([]byte, 4)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		_, _ = io.ReadFull(conn, make([]byte, binary.BigEndian.Uint32(header)))
		_, _ = conn.Write([]byte{0xff, 0xff, 0xff, 0xff})
		time.Sleep(time.Second)
	}()

	conn, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	start := time.Now()
	_, err = sendTCP(conn, []byte("request"))
	require.ErrorContains(t, err, "limit is")
	require.Less(t, time.Since(start), 900*time.Millisecond, "should fail on the header, not wait for a body")
}

func TestHashcatConvertersRejectShortCipher(t *testing.T) {
	var ticket messages.Ticket
	ticket.EncPart.Cipher = []byte{1, 2, 3}
	_, err := TGStoHashcat(ticket, "user")
	require.Error(t, err)

	var asrep messages.ASRep
	asrep.EncPart.Cipher = []byte{1, 2, 3}
	_, err = ASRepToHashcat(asrep)
	require.Error(t, err)

	ticket.EncPart.Cipher = make([]byte, 32)
	got, err := TGStoHashcat(ticket, "user")
	require.NoError(t, err)
	require.Contains(t, got, "$krb5tgs$")
	asrep.EncPart.Cipher = make([]byte, 32)
	got, err = ASRepToHashcat(asrep)
	require.NoError(t, err)
	require.Contains(t, got, "$krb5asrep$")
}
