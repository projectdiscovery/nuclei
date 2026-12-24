package net

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// maxDatagram is the largest UDP payload.
const maxDatagram = 65535

type (
	// UDPConn is a UDP socket that can send to any address and reports where
	// each received packet came from. Create it with ListenUDP.
	// @example
	// ```javascript
	// const net = require('nuclei/net');
	// const udp = net.ListenUDP();
	// udp.SendTo(query, 'acme.com:5353');
	// const reply = udp.RecvFrom(4096);
	// log(reply.Address, reply.Data.length);
	// ```
	UDPConn struct {
		conn        net.PacketConn
		executionID string
		timeout     time.Duration
	}

	// UDPPacket is a packet received by UDPConn.RecvFrom.
	UDPPacket struct {
		// Data is the packet payload.
		Data jsutils.Uint8Array
		// Address is the sender as host:port.
		Address string
	}
)

// ListenUDP opens a UDP socket for sending to and receiving from any
// address. localAddress optionally sets the local address (default: any
// interface, random port). An explicit address that is not loopback needs
// -allow-local-file-access, like Listen, since the socket accepts packets
// from any sender. Targets are checked against the network policy on every
// send. It fails when a proxy is configured, since UDP packets cannot go
// through it.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.SetTimeoutMs(500);
// udp.SendTo(bytes.FromHex('000000000001000000000000'), Host + ':5353');
// const reply = udp.RecvFrom(1500);
// ```
func ListenUDP(ctx context.Context, localAddress ...string) (*UDPConn, error) {
	executionID, err := executionIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	dialers := protocolstate.GetDialersWithId(executionID)
	if dialers == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionID)
	}
	if proxyURLFromContext(ctx) != "" || dialers.SocksProxy {
		return nil, fmt.Errorf("UDP sockets cannot be used while a proxy is configured: packets would bypass the proxy")
	}
	local := ":0"
	if len(localAddress) > 0 && localAddress[0] != "" {
		local = localAddress[0]
		if err := checkListenAddress(dialers, local); err != nil {
			return nil, err
		}
	}
	conn, err := net.ListenPacket("udp", local)
	if err != nil {
		return nil, err
	}
	// close the socket when the script ends, even if it forgets to
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return &UDPConn{conn: conn, executionID: executionID, timeout: getTimeoutFromContext(ctx)}, nil
}

// SendTo sends one packet (Uint8Array, number[], Buffer or string) to
// address (host:port). The host is checked against the network policy.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.SendTo([0x17, 0x00, 0x03, 0x2a], 'acme.com:123');
// ```
func (u *UDPConn) SendTo(data jsutils.BytesLike, address string) error {
	if u.conn == nil {
		return errNoConnection
	}
	payload, err := jsutils.ToBytes(data)
	if err != nil {
		return fmt.Errorf("invalid SendTo data: %w", err)
	}
	target, err := u.resolve(address)
	if err != nil {
		return err
	}
	_ = u.conn.SetWriteDeadline(time.Now().Add(u.timeoutOrDefault()))
	if _, err := u.conn.WriteTo(payload, target); err != nil {
		return err
	}
	return nil
}

// RecvFrom waits for the next packet, up to the timeout, and returns its
// data (at most N bytes, default 65535) and the sender address.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.SendTo(probe, 'acme.com:161');
// const packet = udp.RecvFrom(1500);
// log(packet.Address);
// ```
func (u *UDPConn) RecvFrom(ctx context.Context, N int) (*UDPPacket, error) {
	if u.conn == nil {
		return nil, errNoConnection
	}
	if N == 0 {
		N = maxDatagram
	}
	if err := jsutils.CheckAllocation(int64(N), "receive size"); err != nil {
		return nil, err
	}
	_ = u.conn.SetReadDeadline(time.Now().Add(u.timeoutOrDefault()))
	// read into a buffer that holds any datagram and cap the result at N:
	// some systems (Windows) fail the read and drop the packet when it is
	// larger than the buffer
	buf := make([]byte, maxDatagram)
	n, from, err := u.conn.ReadFrom(buf)
	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("no packet received before the timeout")
		}
		return nil, err
	}
	data, err := jsutils.BytesToValue(ctx, buf[:min(n, N)])
	if err != nil {
		return nil, err
	}
	return &UDPPacket{Data: data, Address: from.String()}, nil
}

// LocalAddress returns the local address of the socket as host:port.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// log(udp.LocalAddress());
// ```
func (u *UDPConn) LocalAddress() string {
	if u.conn == nil {
		return ""
	}
	return u.conn.LocalAddr().String()
}

// SetTimeout sets the send and receive timeout in seconds.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.SetTimeout(2);
// ```
func (u *UDPConn) SetTimeout(seconds int) {
	u.timeout = time.Duration(seconds) * time.Second
}

// SetTimeoutMs sets the send and receive timeout in milliseconds.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.SetTimeoutMs(250);
// ```
func (u *UDPConn) SetTimeoutMs(ms int) {
	u.timeout = time.Duration(ms) * time.Millisecond
}

// Close closes the socket.
// @example
// ```javascript
// const net = require('nuclei/net');
// const udp = net.ListenUDP();
// udp.Close();
// ```
func (u *UDPConn) Close() error {
	if u.conn == nil {
		return nil
	}
	err := u.conn.Close()
	u.conn = nil
	return err
}

func (u *UDPConn) timeoutOrDefault() time.Duration {
	if u.timeout <= 0 {
		return defaultTimeout
	}
	return u.timeout
}

// resolve checks the target against the network policy and resolves it.
func (u *UDPConn) resolve(address string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port in address %q", address)
	}
	// RecvFrom reports link-local senders with a scope zone ([fe80::1%eth0]:5353):
	// the policy sees the bare address and the zone is kept so replies can reach them
	host, zone := splitZone(host)
	if !protocolstate.IsHostAllowed(u.executionID, host) {
		return nil, fmt.Errorf("host %s is not allowed by network policy", host)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		dialers := protocolstate.GetDialersWithId(u.executionID)
		if dialers == nil {
			return nil, fmt.Errorf("dialers not initialized for %s", u.executionID)
		}
		dns, err := dialers.Fastdialer.GetDNSData(host)
		if err != nil {
			return nil, fmt.Errorf("could not resolve %s: %w", host, err)
		}
		for _, a := range append(append([]string{}, dns.A...), dns.AAAA...) {
			if ip = net.ParseIP(a); ip != nil {
				break
			}
		}
		if ip == nil {
			return nil, fmt.Errorf("could not resolve %s", host)
		}
		// the resolved address is checked too, so a name cannot point past the policy
		if !protocolstate.IsHostAllowed(u.executionID, ip.String()) {
			return nil, fmt.Errorf("host %s (%s) is not allowed by network policy", host, ip)
		}
	}
	return &net.UDPAddr{IP: ip, Port: port, Zone: zone}, nil
}

// splitZone separates the scope zone from an IPv6 literal such as
// fe80::1%eth0. Anything else is returned unchanged.
func splitZone(host string) (string, string) {
	bare, zone, found := strings.Cut(host, "%")
	if !found || zone == "" || !strings.Contains(bare, ":") || net.ParseIP(bare) == nil {
		return host, ""
	}
	return bare, zone
}
