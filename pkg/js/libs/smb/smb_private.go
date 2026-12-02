package smb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/praetorian-inc/fingerprintx/pkg/plugins"
	"github.com/praetorian-inc/fingerprintx/pkg/plugins/services/smb"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	zgrabsmb "github.com/zmap/zgrab2/lib/smb/smb"
)

type smbInfoDialFunc func(context.Context) (net.Conn, error)

// ==== private helper functions/methods ====

// collectSMBv2Metadata collects metadata for SMBv2 services.
// @memo
func collectSMBv2Metadata(ctx context.Context, executionId string, host string, port int, timeout time.Duration) (*plugins.ServiceSMB, error) {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	conn, err := dialer.Fastdialer.Dial(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.Close()
	}()

	metadata, err := smb.DetectSMBv2(conn, timeout)
	if err != nil {
		return nil, err
	}
	return metadata, nil
}

// getSMBInfo
func getSMBInfo(conn net.Conn, setupSession, v1 bool) (*zgrabsmb.SMBLog, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() {
		_ = conn.SetDeadline(time.Time{})
	}()

	result, err := zgrabsmb.GetSMBLog(conn, setupSession, v1, false)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// updateSMBv1Support probes the server over SMBv1 after an SMBv2 negotiation.
// The probe sets up a session as well, because NativeOs, NTLM and GroupName are
// only filled from the SMBv1 session-setup response and never by the SMBv2 path.
// The probe reuses the connection that used to be a bare SMBv1 negotiate, so a
// server is still dialed once more, not twice.
func updateSMBv1Support(ctx context.Context, result *zgrabsmb.SMBLog, dial smbInfoDialFunc) {
	if result == nil || (result.SupportV1 && hasSMBv1Session(result)) {
		return
	}

	conn, err := dial(ctx)
	if err != nil {
		return
	}
	defer func() {
		_ = conn.Close()
	}()

	v1Result, err := probeSMBv1(conn)
	if errors.Is(err, errSMBv1ParsePanic) {
		// The server speaks SMBv1 but its session reply could not be parsed.
		// Keep the detection from a negotiate-only probe on a fresh connection.
		v1Result, err = negotiateSMBv1(ctx, dial)
	}
	if err != nil || v1Result == nil || !v1Result.SupportV1 {
		return
	}
	result.SupportV1 = true
	if result.NativeOs == "" {
		result.NativeOs = v1Result.NativeOs
	}
	if result.NTLM == "" {
		result.NTLM = v1Result.NTLM
	}
	if result.GroupName == "" {
		result.GroupName = v1Result.GroupName
	}
}

// probeSMBv1 runs the SMBv1 probe and contains a panic from the parser, which
// can index past the end of a truncated session reply. A malformed reply from
// the server then only costs the probe and leaves the SMBv2 result unchanged.
func probeSMBv1(conn net.Conn) (result *zgrabsmb.SMBLog, err error) {
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, fmt.Errorf("%w: %v", errSMBv1ParsePanic, r)
		}
	}()
	return getSMBInfo(conn, true, true)
}

var errSMBv1ParsePanic = errors.New("smbv1 probe: malformed reply")

func negotiateSMBv1(ctx context.Context, dial smbInfoDialFunc) (result *zgrabsmb.SMBLog, err error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.Close()
	}()
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, fmt.Errorf("%w: %v", errSMBv1ParsePanic, r)
		}
	}()
	return getSMBInfo(conn, false, true)
}

func hasSMBv1Session(result *zgrabsmb.SMBLog) bool {
	return result.NativeOs != "" || result.NTLM != "" || result.GroupName != ""
}
