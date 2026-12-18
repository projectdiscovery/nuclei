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
func updateSMBv1Support(ctx context.Context, result *zgrabsmb.SMBLog, dial smbInfoDialFunc) {
	if result == nil {
		return
	}

	conn, err := dial(ctx)
	if err != nil {
		return
	}
	defer func() {
		_ = conn.Close()
	}()

	seen := &negotiateWatcher{Conn: conn}
	v1Result, err := probeSMBv1(seen)
	if errors.Is(err, errSMBv1ParsePanic) && seen.answeredV1() {
		// The server answered the SMBv1 negotiate, so it speaks SMBv1, but its
		// session reply could not be parsed. Keep the detection; there are no
		// session fields to read.
		result.SupportV1 = true
		return
	}
	if err != nil || v1Result == nil || !v1Result.SupportV1 {
		return
	}
	result.SupportV1 = true
	result.NativeOs = v1Result.NativeOs
	result.NTLM = v1Result.NTLM
	result.GroupName = v1Result.GroupName
}

// negotiateWatcher remembers the start of what the server sent, so a probe that
// fails while parsing a later reply can still tell the negotiate was answered
// with an SMBv1 header.
type negotiateWatcher struct {
	net.Conn
	head []byte
}

func (w *negotiateWatcher) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if room := 8 - len(w.head); room > 0 && n > 0 {
		w.head = append(w.head, p[:min(n, room)]...)
	}
	return n, err
}

// answeredV1 reports whether the first frame the server sent (a 4-byte length,
// then the protocol id) carried the SMBv1 protocol id.
func (w *negotiateWatcher) answeredV1() bool {
	return len(w.head) >= 8 && string(w.head[4:8]) == zgrabsmb.ProtocolSmb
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
