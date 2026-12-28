package ftp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	libnet "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/net"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

const (
	defaultTimeout   = 10 * time.Second
	maxResponseLines = 1024
	maxResponseBytes = 64 * 1024
)

type (
	// ConnectOptions contains connection options for an FTP server.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const opts = new ftp.ConnectOptions();
	// opts.StartTLS = true;
	// opts.Timeout = 5;
	// ```
	ConnectOptions struct {
		TLS                bool  `json:"tls,omitempty"`
		StartTLS           bool  `json:"starttls,omitempty"`
		InsecureSkipVerify *bool `json:"insecure_skip_verify,omitempty"`
		Timeout            int   `json:"timeout,omitempty"`
	}

	// ConnectResult is the response returned by an FTP connection or command.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const client = new ftp.Client();
	// const res = client.Connect('ftp.example.com', 21);
	// log(res.Success, res.Code, res.Banner);
	// ```
	ConnectResult struct {
		Success    bool   `json:"success"`
		Code       int    `json:"code,omitempty"`
		Banner     string `json:"banner,omitempty"`
		Message    string `json:"message,omitempty"`
		TLSEnabled bool   `json:"tls_enabled,omitempty"`
	}

	// Client is an FTP/FTPS client for checking FTP banners, anonymous access, authentication, and server capabilities.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const client = new ftp.Client();
	// const res = client.Connect('ftp.example.com', 21);
	// if (res.Success && client.Login('anonymous', 'anonymous@example.com')) {
	//     const feats = client.Features();
	//     log(feats);
	// }
	// client.Close();
	// ```
	Client struct {
		conn       net.Conn
		reader     *bufio.Reader
		tlsEnabled bool
		timeout    time.Duration
		mu         sync.Mutex
	}
)

func resolveOptions(opts ...ConnectOptions) (useTLS bool, startTLS bool, insecure bool, timeout time.Duration) {
	insecure = true
	timeout = defaultTimeout
	if len(opts) == 0 {
		return
	}
	o := opts[0]
	useTLS = o.TLS
	startTLS = o.StartTLS
	if o.InsecureSkipVerify != nil {
		insecure = *o.InsecureSkipVerify
	}
	if o.Timeout > 0 {
		timeout = time.Duration(o.Timeout) * time.Second
	}
	return
}

func validateSingleLine(s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("invalid control character in FTP argument")
	}
	return nil
}

func effectiveDeadline(ctx context.Context, timeout time.Duration) time.Time {
	dl := time.Now().Add(timeout)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			return ctxDL
		}
	}
	return dl
}

// armDeadline sets the connection deadline and expires it when ctx is cancelled
// so an in-flight read does not wait for the full timeout.
func armDeadline(ctx context.Context, conn net.Conn, timeout time.Duration) func() {
	_ = conn.SetDeadline(effectiveDeadline(ctx, timeout))
	if ctx == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

func probeFTPCommand(ctx context.Context, conn net.Conn, reader *bufio.Reader, cmd string, timeout time.Duration) (int, error) {
	stop := armDeadline(ctx, conn, timeout)
	defer stop()
	if _, err := fmt.Fprintf(conn, "%s\r\n", cmd); err != nil {
		return 0, err
	}
	code, _, _, err := readFinalResponse(reader)
	return code, err
}

func contextErr(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func upgradeTLS(ctx context.Context, conn net.Conn, host string, insecure bool) (net.Conn, error) {
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS12,
		ServerName:         tlsServerName(ctx, host),
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

// tlsServerName is the name the handshake offers: the scan's SNI override when it
// has one, otherwise the host. A scan that sets -sni means it, and offering the
// host instead fails the handshake against a server that serves that name only.
func tlsServerName(ctx context.Context, host string) string {
	if ctx == nil {
		return host
	}
	executionID, _ := ctx.Value("executionId").(string) //nolint:staticcheck // the runtime sets this key
	if executionID == "" {
		return host
	}
	dialers := protocolstate.GetDialersWithId(executionID)
	if dialers == nil || dialers.SNIName == "" {
		return host
	}
	return dialers.SNIName
}

func dialFTP(ctx context.Context, host string, port int, useTLS, insecure bool, timeout time.Duration) (net.Conn, error) {
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid host or port")
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := libnet.Dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	_ = conn.SetDeadline(effectiveDeadline(ctx, timeout))

	if useTLS {
		tlsConn, err := upgradeTLS(ctx, conn, host, insecure)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake failed: %w", err)
		}
		conn = tlsConn
		_ = conn.SetDeadline(effectiveDeadline(ctx, timeout))
	}

	return conn, nil
}

// readLineBounded reads a single '\n'-terminated line without buffering more than remaining bytes in memory.
func readLineBounded(r *bufio.Reader, remaining int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > remaining {
			return "", errors.New("FTP response exceeded maximum size")
		}
		buf = append(buf, frag...)
		if err == nil {
			return string(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(buf) > 0 && errors.Is(err, io.EOF) {
			return string(buf), io.EOF
		}
		return "", err
	}
}

// readResponse reads a single-line or RFC 959 multi-line FTP reply, bounded by maxResponseLines and maxResponseBytes.
func readResponse(r *bufio.Reader) (int, string, []string, error) {
	var lines []string
	var totalBytes int
	expectedCode := -1

	for len(lines) < maxResponseLines {
		if totalBytes >= maxResponseBytes {
			return 0, "", nil, errors.New("FTP response exceeded maximum size")
		}
		line, err := readLineBounded(r, maxResponseBytes-totalBytes)
		totalBytes += len(line)
		if err != nil {
			if len(line) == 0 && errors.Is(err, io.EOF) {
				return 0, "", nil, io.EOF
			}
			if errors.Is(err, io.EOF) {
				return 0, "", nil, io.ErrUnexpectedEOF
			}
			return 0, "", nil, err
		}

		trimmed := strings.TrimRight(line, "\r\n")
		lines = append(lines, trimmed)

		if expectedCode < 0 {
			if len(trimmed) < 3 {
				return 0, "", nil, fmt.Errorf("malformed FTP response line: %q", trimmed)
			}
			code, convErr := strconv.Atoi(trimmed[:3])
			if convErr != nil {
				return 0, "", nil, fmt.Errorf("invalid FTP response code: %q", trimmed)
			}
			if len(trimmed) == 3 || trimmed[3] == ' ' {
				msg := ""
				if len(trimmed) > 4 {
					msg = trimmed[4:]
				}
				return code, msg, lines, nil
			}
			if trimmed[3] != '-' {
				return 0, "", nil, fmt.Errorf("malformed FTP response separator: %q", trimmed)
			}
			expectedCode = code
		} else {
			prefix := fmt.Sprintf("%03d ", expectedCode)
			if strings.HasPrefix(trimmed, prefix) || trimmed == fmt.Sprintf("%03d", expectedCode) {
				return expectedCode, formatMultiLineMessage(expectedCode, lines), lines, nil
			}
		}
	}

	return 0, "", nil, errors.New("FTP response exceeded maximum line count")
}

// formatMultiLineMessage strips the FTP reply code prefixes from multi-line replies
// so single-line and multi-line banners/messages have consistent formatting.
func formatMultiLineMessage(code int, lines []string) string {
	dashPrefix := fmt.Sprintf("%03d-", code)
	spacePrefix := fmt.Sprintf("%03d ", code)
	exactCode := fmt.Sprintf("%03d", code)

	stripped := make([]string, 0, len(lines))
	for i, ln := range lines {
		switch {
		case i < len(lines)-1 && strings.HasPrefix(ln, dashPrefix):
			ln = ln[len(dashPrefix):]
		case i == len(lines)-1 && strings.HasPrefix(ln, spacePrefix):
			ln = ln[len(spacePrefix):]
		case i == len(lines)-1 && ln == exactCode:
			ln = ""
		}
		if ln != "" {
			stripped = append(stripped, ln)
		}
	}
	return strings.Join(stripped, "\n")
}

// isPreliminaryReply reports whether a reply is a 1yz preliminary one. It only
// says that the final reply follows it (RFC 959 section 4.2), so a caller that
// acts on it acts before the server has answered.
func isPreliminaryReply(code int) bool {
	return code >= 100 && code < 200
}

// isCompleteReply reports whether a reply says the command finished: 2yz. A 3yz
// reply asks for more information (331 wants the password), so the command it
// answers has not completed.
func isCompleteReply(code int) bool {
	return code >= 200 && code < 300
}

// maxPreliminaryReplies bounds the preliminary replies a server may send before
// its final answer. RFC 959 section 4.2 allows one 1yz reply per command, so this
// bound is leniency towards servers that send more, not a limit the RFC sets: it
// is here because a server that only ever sends 1yz replies would otherwise hold
// the client until its deadline expires.
const maxPreliminaryReplies = 8

// readFinalResponse reads replies until one is not preliminary, so every caller
// that decides on a code decides on the server's final answer. A server may send
// 120 before its 220 greeting.
func readFinalResponse(r *bufio.Reader) (int, string, []string, error) {
	code, msg, lines, err := readResponse(r)
	for preliminary := 0; err == nil && isPreliminaryReply(code); preliminary++ {
		if preliminary >= maxPreliminaryReplies {
			return 0, "", nil, fmt.Errorf("FTP server sent more than %d preliminary replies without answering", maxPreliminaryReplies)
		}
		code, msg, lines, err = readResponse(r)
	}
	return code, msg, lines, err
}

// IsFTP checks whether the target host:port is running an FTP service.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const isFtp = ftp.IsFTP('ftp.example.com', 21);
// log(isFtp);
// ```
func IsFTP(ctx context.Context, host string, port int) (bool, error) {
	conn, err := dialFTP(ctx, host, port, false, true, defaultTimeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// A peer that sends no well-formed FTP reply is not FTP; only a cancelled
	// or expired ctx is reported as an error.
	reader := bufio.NewReaderSize(conn, 4096)
	// One deadline bounds the greeting and every probe together.
	deadline := time.Now().Add(defaultTimeout)
	stop := armDeadline(ctx, conn, defaultTimeout)
	code, _, _, err := readFinalResponse(reader)
	stop()
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, nil
	}
	if code != 220 {
		return false, nil
	}

	// An SMTP server also greets with 220. Confirm FTP using FTP-specific
	// commands and reply codes: SYST (215), falling back to FEAT (211, RFC 2389)
	// and NOOP (200, RFC 959; SMTP replies 250) when SYST is unsupported.
	probes := []struct {
		cmd      string
		wantCode int
	}{
		{cmd: "SYST", wantCode: 215},
		{cmd: "FEAT", wantCode: 211},
		{cmd: "NOOP", wantCode: 200},
	}
	var probeCode int
	for _, p := range probes {
		probeCode, err = probeFTPCommand(ctx, conn, reader, p.cmd, time.Until(deadline))
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, nil
		}
		if probeCode == p.wantCode {
			return true, nil
		}
		// 202/500/501/502/504 all say this command is not usable here:
		// superfluous, syntax, parameter, or not implemented. The next probe
		// still may be.
		if probeCode != 202 && probeCode != 500 && probeCode != 501 && probeCode != 502 && probeCode != 504 && probeCode != 530 {
			return false, nil
		}
	}
	// A server that requires login before any other command replies 530 to
	// all of the above; its reply to USER (331, 332 or 230) still marks it FTP.
	if probeCode == 530 {
		probeCode, err = probeFTPCommand(ctx, conn, reader, "USER anonymous", time.Until(deadline))
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, nil
		}
		return probeCode == 331 || probeCode == 332 || probeCode == 230, nil
	}
	return false, nil
}

// GrabBanner connects to an FTP server and returns its 220 greeting banner.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const banner = ftp.GrabBanner('ftp.example.com', 21);
// log(banner);
// ```
func GrabBanner(ctx context.Context, host string, port int) (string, error) {
	client := &Client{}
	res, err := client.Connect(ctx, host, port)
	if err != nil {
		return "", err
	}
	_ = client.Close()
	if !res.Success {
		return "", fmt.Errorf("unexpected FTP greeting code %d: %s", res.Code, res.Message)
	}
	return res.Banner, nil
}

// IsAnonymousAllowed checks whether an FTP server permits anonymous login.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const allowed = ftp.IsAnonymousAllowed('ftp.example.com', 21);
// log(allowed);
// ```
func IsAnonymousAllowed(ctx context.Context, host string, port int) (bool, error) {
	return CheckLogin(ctx, host, port, "anonymous", "anonymous@example.com")
}

// CheckLogin connects to an FTP server and tests authentication with the given credentials.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const ok = ftp.CheckLogin('ftp.example.com', 21, 'admin', 'password');
// log(ok);
// ```
func CheckLogin(ctx context.Context, host string, port int, username, password string) (bool, error) {
	client := &Client{}
	res, err := client.Connect(ctx, host, port)
	if err != nil {
		return false, err
	}
	defer func() { _ = client.Close() }()

	if !res.Success {
		return false, nil
	}
	return client.Login(ctx, username, password)
}

// Connect establishes a connection to an FTP/FTPS server and reads its greeting banner.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// const res = client.Connect('ftp.example.com', 21);
// log(res.Success, res.Banner);
// ```
func (c *Client) Connect(ctx context.Context, host string, port int, opts ...ConnectOptions) (ConnectResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Close and clear any existing connection before dialing so an early return
	// cannot leave a stale socket usable by subsequent Login/Command calls.
	c.invalidateLocked()

	useTLS, startTLS, insecure, timeout := resolveOptions(opts...)

	conn, err := dialFTP(ctx, host, port, useTLS, insecure, timeout)
	if err != nil {
		return ConnectResult{}, err
	}

	reader := bufio.NewReaderSize(conn, 4096)
	stop := armDeadline(ctx, conn, timeout)
	code, msg, _, err := readFinalResponse(reader)
	stop()
	if err != nil {
		_ = conn.Close()
		return ConnectResult{}, contextErr(ctx, err)
	}

	result := ConnectResult{
		Success:    code == 220,
		Code:       code,
		Banner:     msg,
		Message:    msg,
		TLSEnabled: useTLS,
	}

	if code != 220 {
		_ = conn.Close()
		return result, nil
	}
	if startTLS && !useTLS {
		stop = armDeadline(ctx, conn, timeout)
		_, writeErr := fmt.Fprintf(conn, "AUTH TLS\r\n")
		var authCode int
		var authMsg string
		if writeErr == nil {
			authCode, authMsg, _, err = readFinalResponse(reader)
		}
		stop()
		if writeErr != nil {
			_ = conn.Close()
			return ConnectResult{}, contextErr(ctx, writeErr)
		}
		if err != nil {
			_ = conn.Close()
			return ConnectResult{}, contextErr(ctx, err)
		}
		if authCode != 234 {
			_ = conn.Close()
			return ConnectResult{
				Success: false,
				Code:    authCode,
				Banner:  msg,
				Message: authMsg,
			}, nil
		}

		tlsConn, err := upgradeTLS(ctx, conn, host, insecure)
		if err != nil {
			_ = conn.Close()
			return ConnectResult{}, fmt.Errorf("AUTH TLS handshake failed: %w", contextErr(ctx, err))
		}
		conn = tlsConn
		reader = bufio.NewReaderSize(conn, 4096)
		result.TLSEnabled = true
	}

	c.conn = conn
	c.reader = reader
	c.tlsEnabled = result.TLSEnabled
	c.timeout = timeout

	return result, nil
}

func (c *Client) invalidateLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.reader = nil
	c.tlsEnabled = false
	c.timeout = 0
}

func (c *Client) sendAndReadLocked(ctx context.Context, cmd string) (int, string, []string, error) {
	if c.conn == nil || c.reader == nil {
		return 0, "", nil, errors.New("FTP client is not connected")
	}
	if err := validateSingleLine(cmd); err != nil {
		return 0, "", nil, err
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	stop := armDeadline(ctx, c.conn, timeout)
	defer stop()
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", cmd); err != nil {
		c.invalidateLocked()
		return 0, "", nil, contextErr(ctx, err)
	}
	code, msg, lines, err := readFinalResponse(c.reader)
	if err != nil {
		c.invalidateLocked()
		return 0, "", nil, contextErr(ctx, err)
	}
	return code, msg, lines, nil
}

// Login authenticates to the connected FTP server using USER and PASS.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// client.Connect('ftp.example.com', 21);
// const ok = client.Login('anonymous', 'anonymous@example.com');
// log(ok);
// ```
func (c *Client) Login(ctx context.Context, username, password string) (bool, error) {
	if err := validateSingleLine(username); err != nil {
		return false, err
	}
	if err := validateSingleLine(password); err != nil {
		return false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	code, msg, _, err := c.sendAndReadLocked(ctx, "USER "+username)
	if err != nil {
		return false, err
	}

	if code == 230 {
		return true, nil
	}
	if code != 331 && code != 332 {
		if code >= 500 && code < 600 {
			return false, nil
		}
		return false, fmt.Errorf("unexpected USER response %d: %s", code, msg)
	}

	passCode, passMsg, _, err := c.sendAndReadLocked(ctx, "PASS "+password)
	if err != nil {
		return false, err
	}
	if passCode == 230 || passCode == 202 {
		return true, nil
	}
	if passCode == 530 {
		return false, nil
	}
	return false, fmt.Errorf("unexpected PASS response %d: %s", passCode, passMsg)
}

// Features queries the server's supported extensions using the FEAT command (RFC 2389).
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// client.Connect('ftp.example.com', 21);
// const feats = client.Features();
// log(feats);
// ```
func (c *Client) Features(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	code, msg, lines, err := c.sendAndReadLocked(ctx, "FEAT")
	if err != nil {
		return nil, err
	}
	if code != 211 {
		return nil, fmt.Errorf("FEAT failed with code %d: %s", code, msg)
	}

	var features []string
	if len(lines) > 2 {
		for _, ln := range lines[1 : len(lines)-1] {
			trimmed := strings.TrimSpace(ln)
			if trimmed != "" {
				features = append(features, trimmed)
			}
		}
	}
	return features, nil
}

// Syst queries the server's operating system type using the SYST command.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// client.Connect('ftp.example.com', 21);
// const sys = client.Syst();
// log(sys);
// ```
func (c *Client) Syst(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	code, msg, _, err := c.sendAndReadLocked(ctx, "SYST")
	if err != nil {
		return "", err
	}
	if code != 215 {
		return "", fmt.Errorf("SYST failed with code %d: %s", code, msg)
	}
	return msg, nil
}

// Command sends a single raw FTP command and returns the parsed reply.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// client.Connect('ftp.example.com', 21);
// const res = client.Command('STAT');
// log(res.Code, res.Message);
// ```
func (c *Client) Command(ctx context.Context, cmd string) (ConnectResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	code, msg, _, err := c.sendAndReadLocked(ctx, cmd)
	if err != nil {
		return ConnectResult{}, err
	}
	return ConnectResult{
		// 350 is the positive reply to RNFR and REST: the command was accepted.
		Success:    isCompleteReply(code) || code == 350,
		Code:       code,
		Message:    msg,
		TLSEnabled: c.tlsEnabled,
	}, nil
}

// Close sends QUIT best-effort and closes the underlying FTP connection.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client();
// client.Connect('ftp.example.com', 21);
// client.Close();
// ```
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return nil
	}
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(c.conn, "QUIT\r\n")
	err := c.conn.Close()
	c.conn = nil
	c.reader = nil
	c.tlsEnabled = false
	return err
}
