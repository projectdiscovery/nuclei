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
// Constructor: constructor(public host: string, public port: string)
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
	c.nj.Require(protocolstate.IsHostAllowed(executionId, host+":"+port), protocolstate.ErrHostDenied.Msgf(host+":"+port).Error())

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

	code, message, err := greeting(newReplyReader(conn))
	if err != nil {
		return FTPResponse{}, err
	}
	return FTPResponse{IsFTP: code == 220, Banner: message, Code: code}, nil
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

	result, err := loginOn(conn, user, password, useTLS && !implicitTLS, c.host)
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
	conn, err := dialer.Fastdialer.Dial(ctx, "tcp", net.JoinHostPort(c.host, c.port))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(ftpTimeout))

	if !implicitTLS {
		return conn, nil
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: c.host, InsecureSkipVerify: true}) // codeql[go/disabled-certificate-check]
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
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
func greeting(reader *textproto.Reader) (int, string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		code, message, err := readReply(reader)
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
func loginOn(conn net.Conn, user, password string, upgradeWithAuthTLS bool, serverName string) (FTPLoginResponse, error) {
	reader := newReplyReader(conn)
	code, banner, err := greeting(reader)
	if err != nil {
		return FTPLoginResponse{}, err
	}
	if code != 220 {
		return FTPLoginResponse{Code: code, Message: banner, Banner: banner}, nil
	}

	result := FTPLoginResponse{Banner: banner}

	if upgradeWithAuthTLS {
		if code, message, err := command(conn, reader, "AUTH TLS"); err != nil {
			return result, err
		} else if code != 234 {
			result.Code, result.Message = code, message
			return result, nil
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) // codeql[go/disabled-certificate-check]
		if err := tlsConn.Handshake(); err != nil {
			return result, err
		}
		conn = tlsConn
		reader = newReplyReader(conn)
		result.TLS = true
	}

	if code, message, err := command(conn, reader, "USER "+user); err != nil {
		return result, err
	} else if code == 230 {
		result.Success, result.Code, result.Message = true, code, message
		_ = quit(conn, reader)
		return result, nil
	} else if code != 331 {
		result.Code, result.Message = code, message
		return result, nil
	}

	code, message, err := command(conn, reader, "PASS "+password)
	if err != nil {
		return result, err
	}
	result.Code, result.Message = code, message
	result.Success = code == 230
	_ = quit(conn, reader)
	return result, nil
}

func quit(conn net.Conn, reader *textproto.Reader) error {
	_, _, err := command(conn, reader, "QUIT")
	return err
}

// command writes one command and reads its reply.
func command(conn net.Conn, reader *textproto.Reader, line string) (int, string, error) {
	_ = conn.SetDeadline(time.Now().Add(ftpTimeout))
	if _, err := conn.Write([]byte(line + "\r\n")); err != nil {
		return 0, "", err
	}
	return readReply(reader)
}

// newReplyReader reads replies from conn under one buffer, so a reply the
// server already sent is not lost between two commands.
func newReplyReader(conn net.Conn) *textproto.Reader {
	return textproto.NewReader(bufio.NewReader(&limitedReader{reader: conn, remaining: maxReplyBytes}))
}

// readReply reads one reply, including a multiline one, without letting the
// server decide how much memory the template spends on it.
func readReply(reader *textproto.Reader) (int, string, error) {
	code, message, err := reader.ReadResponse(0)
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
