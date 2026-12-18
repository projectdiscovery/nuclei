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

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/projectdiscovery/utils/reader"
	ztls "github.com/zmap/zcrypto/tls"
)

var (
	defaultTimeout = time.Duration(5) * time.Second
	// defaultDialTimeout matches the default -timeout used for the dialer.
	defaultDialTimeout = 10 * time.Second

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

// getDialTimeoutFromContext returns the dial timeout of the execution dialer,
// or defaultDialTimeout when none is configured.
func getDialTimeoutFromContext(ctx context.Context) time.Duration {
	if tv, ok := ctx.Value("timeoutVariants").(*types.Timeouts); ok && tv != nil {
		if tv.DialTimeout > 0 {
			return tv.DialTimeout
		}
	}
	return defaultDialTimeout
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
	// A portless address is refused before any traffic leaves: Go dials an
	// empty port as port 0, which the target never answers.
	if err := protocolstate.ValidateDialAddress(address); err != nil {
		return nil, err
	}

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
	return &NetConn{conn: conn, timeout: timeout}, nil
}

// OpenTLS opens a new TLS connection to the address with a timeout.
// supported protocols: tcp, udp
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443');
// ```
func OpenTLS(ctx context.Context, protocol, address string) (*NetConn, error) {
	return openTLS(ctx, protocol, address, TLSOptions{})
}

type (
	// TLSOptions configures OpenTLSWithOptions. All fields are optional.
	// @example
	// ```javascript
	// const net = require('nuclei/net');
	// const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2'], MaxVersion: 'tls12'});
	// log(conn.NegotiatedProtocol());
	// ```
	TLSOptions struct {
		// ALPN is the list of protocols offered in the ALPN extension, in
		// order of preference (e.g. ['h2', 'http/1.1']). Empty sends no ALPN.
		ALPN []string
		// MinVersion is the lowest TLS version to accept: tls10, tls11,
		// tls12 or tls13. Empty defaults to tls10.
		MinVersion string
		// MaxVersion is the highest TLS version to offer: tls10, tls11,
		// tls12 or tls13. Empty uses the Go default (tls13).
		MaxVersion string
		// ServerName overrides the SNI sent in the ClientHello. Empty uses
		// the host part of the address.
		ServerName string
	}
)

// OpenTLSWithOptions opens a new TLS connection to the address using the
// given ALPN protocols, TLS version range and SNI.
// Use NegotiatedProtocol, TLSVersion and CipherSuite on the returned
// connection to inspect what the server selected.
// supported protocols: tcp
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2', 'http/1.1']});
// if (conn.NegotiatedProtocol() === 'h2') { log('server speaks HTTP/2'); }
// ```
func OpenTLSWithOptions(ctx context.Context, protocol, address string, opts TLSOptions) (*NetConn, error) {
	return openTLS(ctx, protocol, address, opts)
}

// tlsVersions maps TLSOptions version names to crypto/tls versions.
var tlsVersions = map[string]uint16{
	"tls10": tls.VersionTLS10,
	"tls11": tls.VersionTLS11,
	"tls12": tls.VersionTLS12,
	"tls13": tls.VersionTLS13,
}

// parseTLSVersion returns the crypto/tls version for name, or 0 when name is
// empty.
func parseTLSVersion(name string) (uint16, error) {
	if name == "" {
		return 0, nil
	}
	v, ok := tlsVersions[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return 0, fmt.Errorf("invalid TLS version %q (expected tls10, tls11, tls12 or tls13)", name)
	}
	return v, nil
}

// tlsConfigFromOptions builds the client config for address from opts.
func tlsConfigFromOptions(address string, opts TLSOptions) (*tls.Config, error) {
	minVersion, err := parseTLSVersion(opts.MinVersion)
	if err != nil {
		return nil, err
	}
	maxVersion, err := parseTLSVersion(opts.MaxVersion)
	if err != nil {
		return nil, err
	}
	if minVersion == 0 {
		minVersion = tls.VersionTLS10
	}
	if maxVersion != 0 && maxVersion < minVersion {
		return nil, fmt.Errorf("TLS MaxVersion %s is lower than MinVersion %s", opts.MaxVersion, opts.MinVersion)
	}

	config := &tls.Config{
		InsecureSkipVerify: true, // codeql[go/disabled-certificate-check]
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
	}
	if len(opts.ALPN) > 0 {
		config.NextProtos = append([]string(nil), opts.ALPN...)
	}
	config.ServerName = opts.ServerName
	if config.ServerName == "" {
		config.ServerName = dialTargetHost(address)
	}
	return config, nil
}

func openTLS(ctx context.Context, protocol, address string, opts TLSOptions) (*NetConn, error) {
	// The direct path below dials through Fastdialer without going through
	// Dial, so the address is validated here for every branch.
	if err := protocolstate.ValidateDialAddress(address); err != nil {
		return nil, err
	}

	timeout := getTimeoutFromContext(ctx)
	config, err := tlsConfigFromOptions(address, opts)
	if err != nil {
		return nil, err
	}

	// An explicit ServerName must win over the global -sni option. Fastdialer
	// gives the global SNI precedence over both config.ServerName and the
	// context SNI, so dial plain TCP (still through Fastdialer and its network
	// policy) and run the handshake here, as the proxy path does.
	if proxyURL := proxyURLFromContext(ctx); proxyURL != "" || opts.ServerName != "" {
		conn, handshakeFailed, err := dialTLS(ctx, protocol, address, func(c net.Conn) tlsClientConn {
			return tls.Client(c, config)
		})
		if err != nil && handshakeFailed && proxyURL == "" {
			// Fastdialer retries a failed crypto/tls handshake with zcrypto,
			// which still speaks to legacy servers. Do the same for direct
			// dials so they behave like DialTLSWithConfig.
			zconfig := ztlsConfig(config)
			if zconn, _, zerr := dialTLS(ctx, protocol, address, func(c net.Conn) tlsClientConn {
				return ztls.Client(c, zconfig)
			}); zerr == nil {
				conn, err = zconn, nil
			}
		}
		if err != nil {
			return nil, err
		}
		return newTLSNetConn(conn, timeout), nil
	}

	executionId, err := executionIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}
	conn, err := dialer.Fastdialer.DialTLSWithConfig(ctx, protocol, address, config)
	if err != nil {
		return nil, err
	}
	return newTLSNetConn(conn, timeout), nil
}

// tlsClientConn is a client-side TLS connection from crypto/tls or zcrypto.
type tlsClientConn interface {
	net.Conn
	Handshake() error
}

// dialTLS dials address and runs the TLS handshake of the connection that
// client wraps around it. The dial and the handshake are bounded by the dial
// timeout and by any earlier deadline of ctx. handshakeFailed reports whether
// the error came from the handshake itself rather than the dial, a timeout or
// a cancelled context.
func dialTLS(ctx context.Context, protocol, address string, client func(net.Conn) tlsClientConn) (conn net.Conn, handshakeFailed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, getDialTimeoutFromContext(ctx))
	defer cancel()

	rawConn, err := Dial(ctx, protocol, address)
	if err != nil {
		return nil, false, err
	}
	tlsConn := client(rawConn)
	// zcrypto has no HandshakeContext, so expire the connection when ctx ends.
	stop := context.AfterFunc(ctx, func() {
		_ = rawConn.SetDeadline(time.Unix(1, 0))
	})
	err = tlsConn.Handshake()
	if !stop() {
		_ = rawConn.Close()
		return nil, false, fmt.Errorf("TLS handshake failed: %w", ctx.Err())
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, true, fmt.Errorf("TLS handshake failed: %w", err)
	}
	return tlsConn, false, nil
}

// ztlsConfig converts config to the zcrypto config used for the fallback
// handshake, keeping the SNI, ALPN and version bounds.
func ztlsConfig(config *tls.Config) *ztls.Config {
	return &ztls.Config{
		InsecureSkipVerify: config.InsecureSkipVerify, // codeql[go/disabled-certificate-check]
		MinVersion:         config.MinVersion,
		MaxVersion:         config.MaxVersion,
		NextProtos:         config.NextProtos,
		ServerName:         config.ServerName,
	}
}

// newTLSNetConn wraps a TLS connection and records its handshake result.
func newTLSNetConn(conn net.Conn, timeout time.Duration) *NetConn {
	c := &NetConn{conn: conn, timeout: timeout}
	switch tc := conn.(type) {
	case *tls.Conn:
		state := tc.ConnectionState()
		c.tlsState = &tlsState{
			negotiatedProtocol: state.NegotiatedProtocol,
			version:            state.Version,
			cipherSuite:        state.CipherSuite,
		}
	case *ztls.Conn:
		// fastdialer can fall back to zcrypto when crypto/tls fails
		state := tc.ConnectionState()
		c.tlsState = &tlsState{
			negotiatedProtocol: state.NegotiatedProtocol,
			version:            state.Version,
			cipherSuite:        state.CipherSuite,
		}
	}
	return c
}

// tlsState is the handshake result of a TLS NetConn.
type tlsState struct {
	negotiatedProtocol string
	version            uint16
	cipherSuite        uint16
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
		// tlsState is nil for plain connections.
		tlsState *tlsState
		// pendingErr is a read error that arrived together with data in Recv.
		// The data is returned first and the error on the next Recv.
		pendingErr error
	}
)

// NegotiatedProtocol returns the ALPN protocol the server selected (e.g.
// h2 or http/1.1), or an empty string when none was negotiated or the
// connection is not TLS.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2', 'http/1.1']});
// log(conn.NegotiatedProtocol());
// ```
func (c *NetConn) NegotiatedProtocol() string {
	if c.tlsState == nil {
		return ""
	}
	return c.tlsState.negotiatedProtocol
}

// TLSVersion returns the negotiated TLS version (e.g. "TLS 1.3"), or an
// empty string when the connection is not TLS.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443');
// log(conn.TLSVersion());
// ```
func (c *NetConn) TLSVersion() string {
	if c.tlsState == nil {
		return ""
	}
	return tls.VersionName(c.tlsState.version)
}

// CipherSuite returns the negotiated cipher suite name (e.g.
// "TLS_AES_128_GCM_SHA256"), or an empty string when the connection is not
// TLS.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443');
// log(conn.CipherSuite());
// ```
func (c *NetConn) CipherSuite() string {
	if c.tlsState == nil {
		return ""
	}
	return tls.CipherSuiteName(c.tlsState.cipherSuite)
}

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
	c.pendingErr = nil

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

// SendArray sends array data to connection
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SendArray(['hello', 'world']);
// ```
func (c *NetConn) SendArray(data []interface{}) error {
	if c.conn == nil {
		return errNoConnection
	}

	c.setDeadLine()
	defer c.unsetDeadLine()
	input := types.ToByteSlice(data)
	length, err := c.conn.Write(input)
	if err != nil {
		return err
	}
	if length < len(input) {
		return fmt.Errorf("failed to write all bytes (%d bytes written, %d bytes expected)", length, len(input))
	}
	return nil
}

// SendHex sends hex data to connection
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SendHex('68656c6c6f');
// ```
func (c *NetConn) SendHex(data string) error {
	if c.conn == nil {
		return errNoConnection
	}

	c.setDeadLine()
	defer c.unsetDeadLine()
	bin, err := hex.DecodeString(data)
	if err != nil {
		return err
	}
	length, err := c.conn.Write(bin)
	if err != nil {
		return err
	}
	if length < len(bin) {
		return fmt.Errorf("failed to write all bytes (%d bytes written, %d bytes expected)", length, len(bin))
	}
	return nil
}

// Send sends data to the connection with a timeout.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.Send('hello');
// ```
func (c *NetConn) Send(data string) error {
	if c.conn == nil {
		return errNoConnection
	}

	c.setDeadLine()
	defer c.unsetDeadLine()
	bin := []byte(data)
	length, err := c.conn.Write(bin)
	if err != nil {
		return err
	}
	if length < len(bin) {
		return fmt.Errorf("failed to write all bytes (%d bytes written, %d bytes expected)", length, len(data))
	}
	return nil
}

// RecvFull receives data from the connection with a timeout.
// If N is 0, it will read all data sent by the server with 8MB limit.
// it tries to read until N bytes or timeout is reached.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFull(1024);
// ```
func (c *NetConn) RecvFull(N int) ([]byte, error) {
	if c.conn == nil {
		return []byte{}, errNoConnection
	}

	c.setDeadLine()
	defer c.unsetDeadLine()
	if N == 0 {
		// in utils we use -1 to indicate read all rather than 0
		N = -1
	}
	bin, err := reader.ConnReadNWithTimeout(c.conn, int64(N), c.timeout)
	if err != nil {
		return []byte{}, errkit.Wrapf(err, "failed to read %d bytes", N)
	}
	return bin, nil
}

// maxRecvBuffer is the most one Recv call allocates, the 8MB RecvFull names.
// Recv returns whatever the read produced, so a larger N only trims the buffer.
const maxRecvBuffer = 8 << 20

// Recv is similar to RecvFull but does not guarantee full read instead
// it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
// for reading headers or initial bytes from the server this is usually used.
// for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFull.
// When a read returns data together with an error (e.g. the server closed
// the connection right after its last bytes), the data is returned first
// and the error is returned by the next call.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.Recv(1024);
// log(`Received ${data.length} bytes from the server`)
// ```
func (c *NetConn) Recv(N int) ([]byte, error) {
	if c.conn == nil {
		return []byte{}, errNoConnection
	}
	if N == 0 {
		N = 4096
	}
	// N usually comes from a length the server sent. A negative one made
	// make() panic, and a huge one asked for gigabytes of buffer up front.
	if N < 0 {
		return []byte{}, fmt.Errorf("cannot read %d bytes: the count is negative", N)
	}
	N = min(N, maxRecvBuffer)
	if err := c.pendingErr; err != nil {
		c.pendingErr = nil
		return []byte{}, errkit.Wrapf(err, "failed to read %d bytes", N)
	}

	c.setDeadLine()
	defer c.unsetDeadLine()
	b := make([]byte, N)
	n, err := c.conn.Read(b)
	if err != nil {
		if n > 0 {
			// A Read can return data and an error together, e.g. crypto/tls
			// returns the last record's plaintext with io.EOF when the
			// server's close_notify arrives in the same segment. Return the
			// data now and the error on the next call so it isn't lost.
			c.pendingErr = err
			return b[:n], nil
		}
		return []byte{}, errkit.Wrapf(err, "failed to read %d bytes", N)
	}
	return b[:n], nil
}

// RecvFullString receives data from the connection with a timeout
// output is returned as a string.
// If N is 0, it will read all data sent by the server with 8MB limit.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFullString(1024);
// ```
func (c *NetConn) RecvFullString(N int) (string, error) {
	bin, err := c.RecvFull(N)
	if err != nil {
		return "", err
	}
	return string(bin), nil
}

// RecvString is similar to RecvFullString but does not guarantee full read, instead
// it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
// for reading headers or initial bytes from the server this is usually used.
// for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFullString.
// Like Recv, data that arrives with a read error is returned first and
// the error is returned by the next call.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvString(1024);
// ```
func (c *NetConn) RecvString(N int) (string, error) {
	bin, err := c.Recv(N)
	if err != nil {
		return "", err
	}
	return string(bin), nil
}

// RecvFullHex receives data from the connection with a timeout
// in hex format.
// If N is 0,it will read all data sent by the server with 8MB limit.
// until N bytes or timeout is reached.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvFullHex(1024);
// ```
func (c *NetConn) RecvFullHex(N int) (string, error) {
	bin, err := c.RecvFull(N)
	if err != nil {
		return "", err
	}
	return hex.Dump(bin), nil
}

// RecvHex is similar to RecvFullHex but does not guarantee full read instead
// it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
// for reading headers or initial bytes from the server this is usually used.
// for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFull.
// Like Recv, data that arrives with a read error is returned first and
// the error is returned by the next call.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// const data = conn.RecvHex(1024);
// ```
func (c *NetConn) RecvHex(N int) (string, error) {
	bin, err := c.Recv(N)
	if err != nil {
		return "", err
	}
	return hex.Dump(bin), nil
}
