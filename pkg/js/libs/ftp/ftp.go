// Package ftp exposes an FTP and FTPS client to JavaScript templates.
package ftp

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

const (
	// ftpTimeout bounds one dial or one reply, so a server that accepts the
	// connection and then says nothing cannot hold a template open.
	ftpTimeout = 10 * time.Second
	// maxReplyBytes bounds a reply: a multiline reply is read line by line, and
	// a server that never stops talking must not grow the template's memory.
	maxReplyBytes = 16 * 1024
)

type (
	// FTPResponse is the reply to a single FTP command.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const client = new ftp.Client('acme.com', 21);
	// const response = client.IsFTP();
	// log(toJSON(response));
	// ```
	FTPResponse struct {
		IsFTP  bool
		Banner string
		Code   int
	}

	// FTPLoginResponse is the outcome of a login attempt.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const client = new ftp.Client('acme.com', 21);
	// const login = client.Login('anonymous', 'anonymous@');
	// log(toJSON(login));
	// ```
	FTPLoginResponse struct {
		Success bool
		Code    int
		Message string
		Banner  string
		TLS     bool
	}

	// Client is a client for an FTP or FTPS server.
	// @example
	// ```javascript
	// const ftp = require('nuclei/ftp');
	// const client = new ftp.Client('acme.com', 21);
	// ```
	Client struct {
		nj   *utils.NucleiJS
		host string
		port string
	}
)

// NewFTPClient creates a client for the given host and port.
// Constructor: constructor(public host: string, public port: string | number)
func NewFTPClient(call goja.ConstructorCall, runtime *goja.Runtime) *goja.Object {
	c := &Client{nj: utils.NewNucleiJS(runtime)}
	c.nj.ObjectSig = "Client(host, port)"

	host, _ := c.nj.GetArg(call.Arguments, 0).(string)
	port, validPort := portArg(c.nj.GetArg(call.Arguments, 1))

	c.nj.Require(host != "", "host cannot be empty")
	c.nj.Require(validPort, "port must be a valid number")

	portInt, err := strconv.Atoi(port)
	c.nj.Require(err == nil && portInt > 0 && portInt < 65536, "port must be a valid number")

	executionId := c.nj.ExecutionId()
	// JoinHostPort brackets an IPv6 literal: without the brackets the policy
	// reads ::1:21 as the address ::1:21 rather than ::1 on port 21.
	target := net.JoinHostPort(host, port)
	c.nj.Require(protocolstate.IsHostAllowed(executionId, target), protocolstate.ErrHostDenied.Msgf(target).Error())

	c.host = host
	c.port = port
	return utils.LinkConstructor(call, runtime, c)
}

// portArg accepts the port as a string or as the number a template writes,
// which is what the runtime passes for `new Client('acme.com', 21)`.
func portArg(value interface{}) (string, bool) {
	switch port := value.(type) {
	case string:
		return port, port != ""
	case int64:
		return strconv.FormatInt(port, 10), true
	case float64:
		if port != math.Trunc(port) {
			return "", false
		}
		return strconv.FormatInt(int64(port), 10), true
	default:
		return "", false
	}
}

// IsFTP checks whether the host answers with an FTP greeting.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client('acme.com', 21);
// const response = client.IsFTP();
// log(toJSON(response));
// ```
func (c *Client) IsFTP() (FTPResponse, error) {
	conn, err := c.dial(false)
	if err != nil {
		return FTPResponse{}, err
	}
	defer func() {
		_ = conn.Close()
	}()

	conversation := newReplies(conn)
	code, message, err := greeting(conversation)
	if err != nil {
		return FTPResponse{}, err
	}
	if code != 220 {
		return FTPResponse{Banner: message, Code: code}, nil
	}
	// SMTP also greets with 220 and answers NOOP with 250, so only FTP's own
	// 200 completion identifies the service.
	noopCode, _, err := command(conversation, "NOOP")
	if err != nil {
		return FTPResponse{}, err
	}
	return FTPResponse{IsFTP: noopCode == 200, Banner: message, Code: noopCode}, nil
}

// Login logs in with the given credentials over plain FTP.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client('acme.com', 21);
// const login = client.Login('anonymous', 'anonymous@');
// log(toJSON(login));
// ```
func (c *Client) Login(user, password string) (FTPLoginResponse, error) {
	c.nj.Require(validCredential(user), "user cannot contain CR or LF")
	c.nj.Require(validCredential(password), "password cannot contain CR or LF")
	return c.login(user, password, false, false)
}

// LoginTLS logs in over FTPS. With implicit set the connection is TLS from the
// first byte, as on port 990; otherwise it starts plain and is upgraded with
// AUTH TLS, as on port 21.
// @example
// ```javascript
// const ftp = require('nuclei/ftp');
// const client = new ftp.Client('acme.com', 990);
// const login = client.LoginTLS('anonymous', 'anonymous@', true);
// log(toJSON(login));
// ```
func (c *Client) LoginTLS(user, password string, implicit bool) (FTPLoginResponse, error) {
	c.nj.Require(validCredential(user), "user cannot contain CR or LF")
	c.nj.Require(validCredential(password), "password cannot contain CR or LF")
	return c.login(user, password, true, implicit)
}

// validCredential reports whether a value can be written as one FTP command
// argument: a CR or LF inside it would end the command and start another.
func validCredential(value string) bool {
	return !strings.ContainsAny(value, "\r\n")
}

func (c *Client) login(user, password string, useTLS, implicitTLS bool) (FTPLoginResponse, error) {
	conn, err := c.dial(implicitTLS)
	if err != nil {
		return FTPLoginResponse{}, err
	}
	defer func() {
		_ = conn.Close()
	}()

	result, err := loginOn(c.nj.Context(), conn, user, password, useTLS && !implicitTLS, c.serverName())
	return loginResponseWithTLS(result, implicitTLS), err
}

// loginResponseWithTLS marks a response from an implicit TLS connection, whose
// handshake happens in dial rather than in the login conversation.
func loginResponseWithTLS(result FTPLoginResponse, implicitTLS bool) FTPLoginResponse {
	if implicitTLS {
		result.TLS = true
	}
	return result
}

func (c *Client) dial(implicitTLS bool) (net.Conn, error) {
	executionId := c.executionId()
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	ctx := c.nj.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	address := net.JoinHostPort(c.host, c.port)
	// An implicit TLS connection uses the scan's TLS configuration, so FTPS
	// follows the same policy as every other protocol instead of carrying one
	// of its own.
	dial := dialer.Fastdialer.Dial
	if implicitTLS {
		dial = dialer.Fastdialer.DialTLS
	}
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(ftpTimeout))
	return conn, nil
}

// executionId returns the scan's execution id, or "" when the runtime has none:
// the getter asserts the type of a value a template can run without.
func (c *Client) executionId() (id string) {
	if c == nil || c.nj == nil {
		return ""
	}
	defer func() {
		_ = recover()
	}()
	return c.nj.ExecutionId()
}

// greeting reads the server's first reply, skipping the 120 preliminary notice
// a busy server sends before its 220 greeting.
func greeting(conversation *replies) (int, string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		code, message, err := conversation.read()
		if err != nil {
			return 0, "", err
		}
		if code != 120 {
			return code, message, nil
		}
	}
	return 120, "", nil
}

// loginOn runs the login conversation on conn. upgradeWithAuthTLS asks the
// server to start TLS before the credentials are sent, which is how FTPS works
// on a port that starts plain.
func loginOn(ctx context.Context, conn net.Conn, user, password string, upgradeWithAuthTLS bool, serverName string) (FTPLoginResponse, error) {
	conversation := newReplies(conn)
	code, banner, err := greeting(conversation)
	if err != nil {
		return FTPLoginResponse{}, err
	}
	if code != 220 {
		return FTPLoginResponse{Code: code, Message: banner, Banner: banner}, nil
	}

	result := FTPLoginResponse{Banner: banner}

	if upgradeWithAuthTLS {
		if code, message, err := command(conversation, "AUTH TLS"); err != nil {
			return result, err
		} else if code != 234 {
			result.Code, result.Message = code, message
			return result, nil
		}
		if ctx == nil {
			ctx = context.Background()
		}
		tlsConn := tls.Client(conn, tlsConfigFor(serverName))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return result, err
		}
		conversation = newReplies(tlsConn)
		result.TLS = true
	}

	if code, message, err := command(conversation, "USER "+user); err != nil {
		return result, err
	} else if code == 230 {
		result.Success, result.Code, result.Message = true, code, message
		_ = quit(conversation)
		return result, nil
	} else if code != 331 {
		result.Code, result.Message = code, message
		return result, nil
	}

	code, message, err := command(conversation, "PASS "+password)
	if err != nil {
		return result, err
	}
	result.Code, result.Message = code, message
	result.Success = code == 230
	_ = quit(conversation)
	return result, nil
}

func quit(conversation *replies) error {
	_, _, err := command(conversation, "QUIT")
	return err
}

// command writes one command and reads its reply.
func command(conversation *replies, line string) (int, string, error) {
	if !validCredential(line) {
		return 0, "", fmt.Errorf("ftp command cannot contain CR or LF")
	}
	_ = conversation.conn.SetDeadline(time.Now().Add(ftpTimeout))
	if _, err := conversation.conn.Write([]byte(line + "\r\n")); err != nil {
		return 0, "", err
	}
	return conversation.read()
}

// serverName returns the name the explicit TLS handshake offers: the scan's
// SNI override when it has one, otherwise the target host. The implicit path
// gets the same precedence from the dialer.
func (c *Client) serverName() string {
	if dialers := protocolstate.GetDialersWithId(c.executionId()); dialers != nil && dialers.SNIName != "" {
		return dialers.SNIName
	}
	return c.host
}

// tlsConfigFor returns the scan's TLS configuration for a host: the dialer's
// default, which the scan can replace, with the given name for SNI.
func tlsConfigFor(serverName string) *tls.Config {
	config := fastdialer.DefaultTLSConfig.Clone()
	// The default configuration offers HTTP/1.1 over ALPN, which belongs to a
	// web handshake: a server that refuses the offer fails the upgrade before
	// authentication. An FTP handshake offers no protocol at all.
	config.NextProtos = nil
	if serverName != "" {
		config.ServerName = serverName
	}
	return config
}

// replies reads one conversation's replies under one buffer, so a reply the
// server already sent is not lost between two commands. Each reply gets the
// full byte budget, which is why the budget lives here rather than in the
// buffer: a long conversation must not run out of budget part way through.
type replies struct {
	conn    net.Conn
	limited *limitedReader
	reader  *textproto.Reader
}

func newReplies(conn net.Conn) *replies {
	limited := &limitedReader{reader: conn}
	return &replies{conn: conn, limited: limited, reader: textproto.NewReader(bufio.NewReader(limited))}
}

// read returns the next reply, including a multiline one, without letting the
// server decide how much memory the template spends on it.
func (r *replies) read() (int, string, error) {
	r.limited.remaining = maxReplyBytes
	code, message, err := r.reader.ReadResponse(0)
	if err != nil {
		return 0, "", err
	}
	return code, strings.TrimSpace(message), nil
}

// limitedReader fails once a reply has read its budget, so a server that keeps
// talking ends the read instead of growing it.
type limitedReader struct {
	reader    io.Reader
	remaining int
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, fmt.Errorf("ftp reply exceeded %d bytes", maxReplyBytes)
	}
	if len(p) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.reader.Read(p)
	l.remaining -= n
	return n, err
}
