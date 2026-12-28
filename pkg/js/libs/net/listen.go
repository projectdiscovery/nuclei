package net

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

type (
	// Listener accepts TCP connections, for example callbacks from a target.
	// It is closed automatically when the script ends. Create it with Listen.
	// @example
	// ```javascript
	// const net = require('nuclei/net');
	// const listener = net.Listen('tcp', '0.0.0.0:0');
	// log(listener.Port());
	// ```
	Listener struct {
		ctx      context.Context
		listener *net.TCPListener
		timeout  time.Duration
	}
)

// Listen opens a TCP listener on address (e.g. "0.0.0.0:0" for any
// interface and a random port). Use it for targets that connect back to the
// scanner. Loopback addresses are always allowed; any other address exposes
// a port to the network and needs -allow-local-file-access. It fails when a
// proxy is configured, since a callback would reveal the scanner's own
// address.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// // ... make the target connect to <scanner ip>:listener.Port() ...
// const callback = listener.Accept();
// log(callback.RemoteAddress(), callback.RecvLine());
// ```
func Listen(ctx context.Context, protocol, address string) (*Listener, error) {
	if protocol != "tcp" {
		return nil, fmt.Errorf("listen supports tcp only (got %q); use ListenUDP for UDP", protocol)
	}
	executionID, err := executionIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	dialers := protocolstate.GetDialersWithId(executionID)
	if dialers == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionID)
	}
	if proxyURLFromContext(ctx) != "" || dialers.SocksProxy {
		return nil, fmt.Errorf("listeners cannot be used while a proxy is configured: a callback would reveal the scanner's address")
	}
	bind, err := checkListenAddress(dialers, address)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}
	tcp := l.(*net.TCPListener)
	// close the listener when the script ends, even if it forgets to
	context.AfterFunc(ctx, func() { _ = tcp.Close() })
	return &Listener{ctx: ctx, listener: tcp, timeout: getTimeoutFromContext(ctx)}, nil
}

// resolveListenAddr resolves a listen address; tests replace it.
var resolveListenAddr = net.ResolveTCPAddr

// checkListenAddress allows loopback listeners freely. Any other address,
// including an empty or unspecified host that binds every interface, exposes
// a port to the network and needs -allow-local-file-access, the opt-in for
// templates that reach outside the scan.
//
// It returns the address to bind: the checked loopback address itself, so a
// host name cannot resolve to another address when the socket binds.
func checkListenAddress(dialers *protocolstate.Dialers, address string) (string, error) {
	if dialers.LocalFileAccessAllowed {
		return address, nil
	}
	addr, err := resolveListenAddr("tcp", address)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", address, err)
	}
	if addr.IP != nil && addr.IP.IsLoopback() {
		return addr.String(), nil
	}
	return "", fmt.Errorf("listening on %q exposes a port to the network: use a loopback address such as 127.0.0.1:0, or enable -allow-local-file-access", address)
}

// Accept waits up to the timeout for the next connection.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// listener.SetTimeout(30);
// const conn = listener.Accept();
// ```
func (l *Listener) Accept() (*NetConn, error) {
	if l.listener == nil {
		return nil, fmt.Errorf("listener is closed")
	}
	timeout := l.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	_ = l.listener.SetDeadline(time.Now().Add(timeout))
	conn, err := l.listener.Accept()
	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("no connection accepted before the timeout")
		}
		return nil, err
	}
	// close the connection when the script ends, even if it forgets to
	stop := context.AfterFunc(l.ctx, func() { _ = conn.Close() })
	return &NetConn{conn: conn, timeout: l.timeout, host: dialTargetHost(conn.RemoteAddr().String()), stopCleanup: stop}, nil
}

// Address returns the listening address as host:port.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '127.0.0.1:0');
// log(listener.Address());
// ```
func (l *Listener) Address() string {
	if l.listener == nil {
		return ""
	}
	return l.listener.Addr().String()
}

// Port returns the listening port.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// log(listener.Port());
// ```
func (l *Listener) Port() int {
	if l.listener == nil {
		return 0
	}
	return l.listener.Addr().(*net.TCPAddr).Port
}

// SetTimeout sets how long Accept waits, in seconds.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// listener.SetTimeout(30);
// ```
func (l *Listener) SetTimeout(seconds int) {
	l.timeout = time.Duration(seconds) * time.Second
}

// SetTimeoutMs sets how long Accept waits, in milliseconds.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// listener.SetTimeoutMs(500);
// ```
func (l *Listener) SetTimeoutMs(ms int) {
	l.timeout = time.Duration(ms) * time.Millisecond
}

// Close stops listening.
// @example
// ```javascript
// const net = require('nuclei/net');
// const listener = net.Listen('tcp', '0.0.0.0:0');
// listener.Close();
// ```
func (l *Listener) Close() error {
	if l.listener == nil {
		return nil
	}
	err := l.listener.Close()
	l.listener = nil
	return err
}

// RemoteAddress returns the address of the other end of the connection as host:port.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// log(conn.RemoteAddress());
// ```
func (c *NetConn) RemoteAddress() string {
	if c.conn == nil {
		return ""
	}
	return c.conn.RemoteAddr().String()
}

// LocalAddress returns the local address of the connection as host:port.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// log(conn.LocalAddress());
// ```
func (c *NetConn) LocalAddress() string {
	if c.conn == nil {
		return ""
	}
	return c.conn.LocalAddr().String()
}
