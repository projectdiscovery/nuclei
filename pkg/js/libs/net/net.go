package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
)

var (
	defaultTimeout = time.Duration(5) * time.Second

	errNoConnection = errors.New("no connection: open one with net.Open or net.OpenTLS")
)

// getTimeoutFromContext returns the configured TCP timeout or defaultTimeout.
func getTimeoutFromContext(ctx context.Context) time.Duration {
	if tv, ok := ctx.Value("timeoutVariants").(*types.Timeouts); ok && tv != nil {
		if tv.TcpReadTimeout > 0 {
			return tv.TcpReadTimeout
		}
	}
	return defaultTimeout
}

func proxyURLFromContext(ctx context.Context) string {
	if proxyURL, ok := ctx.Value("proxyURL").(string); ok {
		return proxyURL
	}
	return ""
}

func executionIDFromContext(ctx context.Context) (string, error) {
	executionId, _ := ctx.Value("executionId").(string)
	if executionId == "" {
		return "", fmt.Errorf("executionId missing from context")
	}
	return executionId, nil
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// dialHTTPProxy establishes a TCP connection through an HTTP CONNECT proxy.
func dialHTTPProxy(ctx context.Context, dial dialFunc, proxyURL string, address string, timeout time.Duration) (net.Conn, error) {
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	proxyAddr := parsed.Host
	if _, _, splitErr := net.SplitHostPort(proxyAddr); splitErr != nil {
		defaultPort := "8080"
		if parsed.Scheme == "https" {
			defaultPort = "443"
		}
		proxyAddr = net.JoinHostPort(proxyAddr, defaultPort)
	}

	proxyConn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("could not connect to proxy %s: %w", proxyAddr, err)
	}
	if parsed.Scheme == "https" {
		config := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
		if hostname := parsed.Hostname(); hostname != "" {
			config.ServerName = hostname
		}
		tlsConn := tls.Client(proxyConn, config)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = proxyConn.Close()
			return nil, fmt.Errorf("could not establish TLS connection to proxy %s: %w", proxyAddr, err)
		}
		proxyConn = tlsConn
	}

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if parsed.User != nil {
		connectReq.Header.Set("Proxy-Authorization", "Basic "+basicAuth(parsed.User))
	}

	_ = proxyConn.SetDeadline(time.Now().Add(timeout))
	if err := connectReq.Write(proxyConn); err != nil {
		_ = proxyConn.Close()
		return nil, fmt.Errorf("could not send CONNECT request: %w", err)
	}

	br := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = proxyConn.Close()
		return nil, fmt.Errorf("could not read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = proxyConn.Close()
		return nil, fmt.Errorf("proxy CONNECT returned status %d", resp.StatusCode)
	}

	// reset deadline after successful CONNECT
	_ = proxyConn.SetDeadline(time.Time{})

	// preserve any bytes the buffered reader consumed past the CONNECT response
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: proxyConn, reader: br}, nil
	}
	return proxyConn, nil
}

// basicAuth encodes proxy user credentials.
func basicAuth(user *url.Userinfo) string {
	username := user.Username()
	password, _ := user.Password()
	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}

func redactProxyURL(proxyURL string) string {
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		return "<invalid proxy URL>"
	}
	parsed.User = nil
	return parsed.String()
}

// bufferedConn preserves bytes buffered during the CONNECT handshake.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// dialTargetHost returns the host portion of a dial address. Addresses that
// are already a bare host are returned unchanged.
func dialTargetHost(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return host
}

// Dial opens a connection using the execution dialer.
// When an HTTP(S) proxy is present in context, TCP dials use HTTP CONNECT.
// Misconfigured proxies return an error instead of silently dialing direct.
func Dial(ctx context.Context, protocol, address string) (net.Conn, error) {
	executionId, err := executionIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	if proxyURL := proxyURLFromContext(ctx); proxyURL != "" {
		if protocol != "tcp" {
			return nil, fmt.Errorf("http proxy does not support protocol %q", protocol)
		}
		parsed, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %s: %w", redactProxyURL(proxyURL), err)
		}
		switch parsed.Scheme {
		case "http", "https":
			// Enforce the network policy on the tunneled target. Direct dials go
			// through Fastdialer, which validates the destination itself, but the
			// proxy path only dials the proxy through Fastdialer and tunnels the
			// target inside an HTTP CONNECT, so the target would otherwise skip the
			// deny-list (-exclude-hosts / -restrict-local-network-access) checks.
			// Split the port off first. IsHostAllowed only does that for a single
			// colon, so an address like [::1]:80 would skip the IP deny list.
			// Do this only for schemes that actually tunnel. IsHostAllowed resolves
			// hostnames, and an earlier check would hide "unsupported proxy scheme"
			// behind a DNS failure.
			if !protocolstate.IsHostAllowed(executionId, dialTargetHost(address)) {
				return nil, fmt.Errorf("host %s is not allowed by network policy", address)
			}
			return dialHTTPProxy(ctx, dialer.Fastdialer.Dial, proxyURL, address, getTimeoutFromContext(ctx))
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q in %s (expected http or https)", parsed.Scheme, redactProxyURL(proxyURL))
		}
	}

	return dialer.Fastdialer.Dial(ctx, protocol, address)
}

// Open opens a new connection to the address with a timeout.
// supported protocols: tcp, udp
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// ```
func Open(ctx context.Context, protocol, address string) (*NetConn, error) {
	timeout := getTimeoutFromContext(ctx)
	conn, err := Dial(ctx, protocol, address)
	if err != nil {
		return nil, err
	}
	return &NetConn{conn: conn, timeout: timeout, host: dialTargetHost(address)}, nil
}

// OpenTLS opens a new TLS connection to the address with a timeout.
// Optional TLS options set the server name (SNI), ALPN protocols, TLS
// versions, certificate verification (off by default) and a client
// certificate.
// supported protocols: tcp, udp
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443');
// ```
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443', { ServerName: 'internal.acme.com', ALPN: ['h2'], MinVersion: '1.2' });
// log(conn.TLSInfo().ALPN);
// ```
func OpenTLS(ctx context.Context, protocol, address string, options ...TLSOptions) (*NetConn, error) {
	timeout := getTimeoutFromContext(ctx)
	host := dialTargetHost(address)
	config, err := buildTLSConfig(host, options)
	if err != nil {
		return nil, err
	}

	if proxyURLFromContext(ctx) != "" {
		conn, err := Dial(ctx, protocol, address)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(conn, config)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake failed: %w", err)
		}
		return &NetConn{conn: tlsConn, timeout: timeout, host: host}, nil
	}

	executionId, err := executionIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}
	if config.ServerName != "" && config.ServerName != host {
		// the dialer replaces the server name with the target host unless
		// it is passed in the context
		ctx = context.WithValue(ctx, fastdialer.SniName, config.ServerName)
	}
	conn, err := dialer.Fastdialer.DialTLSWithConfig(ctx, protocol, address, config)
	if err != nil {
		return nil, err
	}
	return &NetConn{conn: conn, timeout: timeout, host: host}, nil
}

type (
	// NetConn is a connection to a remote host.
	// this is returned/create by Open and OpenTLS functions.
	// @example
	// ```javascript
	// const net = require('nuclei/net');
	// const conn = net.Open('tcp', 'acme.com:80');
	// ```
	NetConn struct {
		// conn is nil when no connection is open.
		conn    net.Conn
		timeout time.Duration
		// host is the dialed host, used as the default TLS server name
		host string
		// pending holds received bytes that have not been read yet, so reads
		// that wait for a delimiter or a pattern never lose data
		pending []byte
	}
)

// Close closes the connection.
// Close does nothing if no connection is open.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.Close();
// ```
func (c *NetConn) Close() error {
	if c.conn == nil {
		return nil
	}

	err := c.conn.Close()
	c.conn = nil
	c.pending = nil

	return err
}

// SetTimeout sets read/write timeout for the connection (in seconds).
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SetTimeout(10);
// ```
func (c *NetConn) SetTimeout(value int) {
	c.timeout = time.Duration(value) * time.Second
}

// setDeadLine sets read/write deadline for the connection (in seconds).
// this is intended to be called before every read/write operation.
func (c *NetConn) setDeadLine() {
	if c.timeout == 0 {
		c.timeout = 5 * time.Second
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
}

// unsetDeadLine unsets read/write deadline for the connection.
func (c *NetConn) unsetDeadLine() {
	_ = c.conn.SetDeadline(time.Time{})
}

// SendArray sends an array to the connection. Each element is written in
// order: numbers as single bytes (0-255), strings as UTF-8 and byte values
// (Uint8Array, Buffer, nested arrays) as raw bytes.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SendArray(['hello', 'world']);
// ```
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SendArray([0x16, 0x03, 0x01, 'payload']);
// ```
func (c *NetConn) SendArray(data jsutils.BytesLike) error {
	if data == nil || goja.IsUndefined(data) || goja.IsNull(data) {
		return fmt.Errorf("SendArray: expected an array, got %v", data)
	}
	input, err := jsutils.FlattenToBytes(data.Export())
	if err != nil {
		return fmt.Errorf("SendArray: %w", err)
	}
	return c.write(input)
}

// SendHex decodes a hex string (whitespace is ignored) and sends it to the
// connection.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SendHex('68656c6c6f');
// ```
func (c *NetConn) SendHex(data string) error {
	bin, err := hex.DecodeString(strings.Join(strings.Fields(data), ""))
	if err != nil {
		return err
	}
	return c.write(bin)
}

// Send sends data to the connection with a timeout. Strings are sent as
// UTF-8; byte values (Uint8Array, number[], ArrayBuffer, Buffer) are sent
// as raw bytes.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.Send('hello');
// ```
// @example
// ```javascript
// const net = require('nuclei/net');
// const bytes = require('nuclei/bytes');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.Send(new bytes.Buffer().WriteU32BE(1).WriteString('hi'));
// ```
func (c *NetConn) Send(data jsutils.BytesLike) error {
	bin, err := jsutils.ToBytes(data)
	if err != nil {
		return fmt.Errorf("Send: %w", err)
	}
	return c.write(bin)
}

// RecvFull receives data from the connection with a timeout.
// If N is 0, it will read all data sent by the server with 8MB limit.
// it tries to read until N bytes or timeout is reached.
// The data is returned as a Uint8Array.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFull(1024);
// ```
func (c *NetConn) RecvFull(ctx context.Context, N int) (jsutils.Uint8Array, error) {
	bin, err := c.recvFull(N)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, bin)
}

// Recv is similar to RecvFull but does not guarantee full read instead
// it creates a buffer of N bytes and returns whatever is returned by the connection
// for reading headers or initial bytes from the server this is usually used.
// for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFull.
// The data is returned as a Uint8Array.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.Recv(1024);
// log(`Received ${data.length} bytes from the server`)
// ```
func (c *NetConn) Recv(ctx context.Context, N int) (jsutils.Uint8Array, error) {
	bin, err := c.recv(N)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, bin)
}

// RecvFullString receives data from the connection with a timeout
// output is returned as a UTF-8 decoded string. For binary data use
// RecvFull, or bytes.ToString(data, 'latin1') which keeps every byte.
// If N is 0, it will read all data sent by the server with 8MB limit.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFullString(1024);
// ```
func (c *NetConn) RecvFullString(N int) (string, error) {
	bin, err := c.recvFull(N)
	if err != nil {
		return "", err
	}
	return string(bin), nil
}

// RecvString is similar to RecvFullString but does not guarantee full read, instead
// it creates a buffer of N bytes and returns whatever is returned by the connection
// for reading headers or initial bytes from the server this is usually used.
// for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFullString.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvString(1024);
// ```
func (c *NetConn) RecvString(N int) (string, error) {
	bin, err := c.recv(N)
	if err != nil {
		return "", err
	}
	return string(bin), nil
}

// RecvFullHex receives data from the connection with a timeout and returns
// it as a lowercase hex string.
// If N is 0,it will read all data sent by the server with 8MB limit.
// until N bytes or timeout is reached.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFullHex(1024);
// ```
func (c *NetConn) RecvFullHex(N int) (string, error) {
	bin, err := c.recvFull(N)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(bin), nil
}

// RecvHex is similar to RecvFullHex but does not guarantee full read instead
// it creates a buffer of N bytes and returns whatever is returned by the connection
// as a lowercase hex string.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvHex(1024);
// ```
func (c *NetConn) RecvHex(N int) (string, error) {
	bin, err := c.recv(N)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(bin), nil
}

// RecvFullHexdump is like RecvFullHex but returns a hexdump (offsets, hex
// and printable characters), as RecvFullHex did previously.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('udp', 'acme.com:5353');
// log(conn.RecvFullHexdump(512));
// ```
func (c *NetConn) RecvFullHexdump(N int) (string, error) {
	bin, err := c.recvFull(N)
	if err != nil {
		return "", err
	}
	return hex.Dump(bin), nil
}

// RecvHexdump is like RecvHex but returns a hexdump (offsets, hex and
// printable characters), as RecvHex did previously.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// log(conn.RecvHexdump(1024));
// ```
func (c *NetConn) RecvHexdump(N int) (string, error) {
	bin, err := c.recv(N)
	if err != nil {
		return "", err
	}
	return hex.Dump(bin), nil
}

func (c *NetConn) write(data []byte) error {
	if c.conn == nil {
		return errNoConnection
	}
	c.setDeadLine()
	defer c.unsetDeadLine()
	length, err := c.conn.Write(data)
	if err != nil {
		return err
	}
	if length < len(data) {
		return fmt.Errorf("failed to write all bytes (%d bytes written, %d bytes expected)", length, len(data))
	}
	return nil
}

func (c *NetConn) recvFull(N int) ([]byte, error) {
	if c.conn == nil {
		return nil, errNoConnection
	}
	if err := jsutils.CheckAllocation(int64(N), "receive size"); err != nil {
		return nil, err
	}
	limit := N
	if N == 0 {
		// read everything the server sends, up to maxReadAll
		limit = maxReadAll
	} else if N > maxReadAll {
		return nil, fmt.Errorf("failed to read %d bytes: at most %d bytes can be read at once", N, maxReadAll)
	}
	c.setDeadLine()
	defer c.unsetDeadLine()
	for len(c.pending) < limit {
		if err := c.fill(); err != nil {
			if isTimeout(err) && len(c.pending) == 0 {
				return nil, errkit.Wrapf(err, "failed to read %d bytes", N)
			}
			if isTimeout(err) || isClosed(err) {
				// return what arrived before the timeout or the end of the stream
				break
			}
			return nil, errkit.Wrapf(err, "failed to read %d bytes", N)
		}
	}
	return c.take(min(limit, len(c.pending))), nil
}

func (c *NetConn) recv(N int) ([]byte, error) {
	if c.conn == nil {
		return nil, errNoConnection
	}
	if err := jsutils.CheckAllocation(int64(N), "receive size"); err != nil {
		return nil, err
	}
	if N == 0 {
		N = 4096
	}
	if len(c.pending) > 0 {
		// data received by an earlier read is returned first
		return c.take(min(N, len(c.pending))), nil
	}
	c.setDeadLine()
	defer c.unsetDeadLine()
	b := make([]byte, N)
	n, err := c.conn.Read(b)
	if n > 0 {
		return b[:n], nil
	}
	if err != nil {
		return nil, errkit.Wrapf(err, "failed to read %d bytes", N)
	}
	return b[:n], nil
}
