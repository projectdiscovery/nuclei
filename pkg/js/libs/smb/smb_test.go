package smb

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
	zgrabsmb "github.com/zmap/zgrab2/lib/smb/smb"
)

func TestUpdateSMBv1SupportPreservesNegotiatedSMB2Version(t *testing.T) {
	version := &zgrabsmb.SMBVersions{
		Major:     2,
		Minor:     1,
		VerString: "SMB 2.1",
	}
	result := &zgrabsmb.SMBLog{
		Version: version,
	}
	dial, done := newSMBv1ProbeDialer()

	updateSMBv1Support(context.Background(), result, dial)

	require.True(t, result.SupportV1)
	require.Same(t, version, result.Version)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("SMBv1 probe was not performed")
	}
}

func TestUpdateSMBv1SupportIgnoresProbeErrors(t *testing.T) {
	result := &zgrabsmb.SMBLog{}

	updateSMBv1Support(context.Background(), result, func(context.Context) (net.Conn, error) {
		return nil, errors.New("dial failed")
	})

	require.False(t, result.SupportV1)
}

func newSMBv1ProbeDialer() (smbInfoDialFunc, <-chan error) {
	done := make(chan error, 1)
	return func(context.Context) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer close(done)
			done <- serveSMBv1Probe(serverConn)
		}()
		return clientConn, nil
	}, done
}

func serveSMBv1Probe(conn net.Conn) error {
	defer func() {
		_ = conn.Close()
	}()

	var requestSize uint32
	if err := binary.Read(conn, binary.BigEndian, &requestSize); err != nil {
		return err
	}
	request := make([]byte, requestSize)
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if len(request) < 4 {
		return io.ErrUnexpectedEOF
	}
	if string(request[:4]) != zgrabsmb.ProtocolSmb {
		return errors.New("expected SMBv1 negotiate request")
	}

	response := []byte(zgrabsmb.ProtocolSmb)
	if err := binary.Write(conn, binary.BigEndian, uint32(len(response))); err != nil {
		return err
	}
	_, err := conn.Write(response)
	return err
}

// An SMBv2 server that also speaks SMBv1 still has to report NativeOs, NTLM and
// GroupName: only the SMBv1 session-setup response carries them, so the probe
// that follows an SMBv2 negotiation must set up a session, not just negotiate.
func TestUpdateSMBv1SupportFillsSessionFields(t *testing.T) {
	result := &zgrabsmb.SMBLog{
		Version: &zgrabsmb.SMBVersions{Major: 3, Minor: 1, VerString: "SMB 3.1.1"},
	}
	dial := func(context.Context) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() { _ = serveSMBv1Session(serverConn, "Unix", "Samba 4.19.5", "WORKGROUP") }()
		return clientConn, nil
	}

	updateSMBv1Support(context.Background(), result, dial)

	require.True(t, result.SupportV1)
	require.Equal(t, "Unix", result.NativeOs)
	require.Equal(t, "Samba 4.19.5", result.NTLM)
	require.Equal(t, "WORKGROUP", result.GroupName)
	require.Equal(t, "SMB 3.1.1", result.Version.VerString)
}

// A session reply that stops after the SMBv1 header must not panic the probe or
// discard the SMBv2 result, and the SMBv1 support the negotiate proved is kept.
func TestUpdateSMBv1SupportSurvivesHeaderOnlySessionReply(t *testing.T) {
	result := &zgrabsmb.SMBLog{
		Version: &zgrabsmb.SMBVersions{Major: 3, Minor: 1, VerString: "SMB 3.1.1"},
	}
	dial := func(context.Context) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer func() { _ = serverConn.Close() }()
			if _, err := readSMBFrame(serverConn); err != nil {
				return
			}
			if err := writeSMBFrame(serverConn, []byte(zgrabsmb.ProtocolSmb)); err != nil {
				return
			}
			if _, err := readSMBFrame(serverConn); err != nil {
				return
			}
			header := make([]byte, zgrabsmb.SmbHeaderV1Length)
			copy(header, zgrabsmb.ProtocolSmb)
			_ = writeSMBFrame(serverConn, header)
		}()
		return clientConn, nil
	}

	require.NotPanics(t, func() { updateSMBv1Support(context.Background(), result, dial) })
	require.Equal(t, "SMB 3.1.1", result.Version.VerString)
	require.Empty(t, result.NativeOs)
	require.True(t, result.SupportV1)
}

// The first connection answers the negotiate and then a header-only session
// reply; the dial for any later connection fails. The negotiate already proved
// SMBv1, so support must be kept without a second connection.
func TestUpdateSMBv1SupportKeptWhenNoFallbackConnectionIsAvailable(t *testing.T) {
	result := &zgrabsmb.SMBLog{
		Version: &zgrabsmb.SMBVersions{Major: 3, Minor: 1, VerString: "SMB 3.1.1"},
	}
	dials := 0
	dial := func(context.Context) (net.Conn, error) {
		dials++
		if dials > 1 {
			return nil, errors.New("no second connection")
		}
		clientConn, serverConn := net.Pipe()
		go func() {
			defer func() { _ = serverConn.Close() }()
			if _, err := readSMBFrame(serverConn); err != nil {
				return
			}
			if err := writeSMBFrame(serverConn, []byte(zgrabsmb.ProtocolSmb)); err != nil {
				return
			}
			if _, err := readSMBFrame(serverConn); err != nil {
				return
			}
			header := make([]byte, zgrabsmb.SmbHeaderV1Length)
			copy(header, zgrabsmb.ProtocolSmb)
			_ = writeSMBFrame(serverConn, header)
		}()
		return clientConn, nil
	}

	updateSMBv1Support(context.Background(), result, dial)
	require.True(t, result.SupportV1)
	require.Equal(t, 1, dials)
	require.Equal(t, "SMB 3.1.1", result.Version.VerString)
}

func readSMBFrame(conn net.Conn) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	frame := make([]byte, size)
	_, err := io.ReadFull(conn, frame)
	return frame, err
}

func writeSMBFrame(conn net.Conn, frame []byte) error {
	if err := binary.Write(conn, binary.BigEndian, uint32(len(frame))); err != nil {
		return err
	}
	_, err := conn.Write(frame)
	return err
}

// serveSMBv1Session answers an SMBv1 negotiate and then a session setup with a
// unicode response that carries the three null-terminated session strings.
func serveSMBv1Session(conn net.Conn, nativeOS, nativeLM, group string) error {
	defer func() {
		_ = conn.Close()
	}()

	if _, err := readSMBFrame(conn); err != nil {
		return err
	}
	if err := writeSMBFrame(conn, []byte(zgrabsmb.ProtocolSmb)); err != nil {
		return err
	}
	if _, err := readSMBFrame(conn); err != nil {
		return err
	}

	response := make([]byte, zgrabsmb.SmbHeaderV1Length)
	copy(response, zgrabsmb.ProtocolSmb)
	response[11] = 0x80 // flags2: unicode strings
	// word count 0, byte count, then one padding byte before the unicode strings
	response = append(response, 0, 0, 0, 0)
	for _, field := range []string{nativeOS, nativeLM, group} {
		for _, unit := range utf16.Encode([]rune(field + "\x00")) {
			response = append(response, byte(unit), byte(unit>>8))
		}
	}
	return writeSMBFrame(conn, response)
}
