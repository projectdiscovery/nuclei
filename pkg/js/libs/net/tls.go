package net

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"time"

	ztls "github.com/zmap/zcrypto/tls"
)

type (
	// TLSOptions configures OpenTLS, OpenTLSWithOptions and UpgradeTLS.
	// Every field is optional.
	// @example
	// ```javascript
	// const net = require('nuclei/net');
	// const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2'], MaxVersion: 'tls12'});
	// log(conn.NegotiatedProtocol());
	// ```
	TLSOptions struct {
		// ServerName overrides the SNI sent in the ClientHello. Empty uses
		// the host part of the address when that is a hostname.
		ServerName string
		// ALPN is the list of protocols offered in the ALPN extension, in
		// order of preference (e.g. ['h2', 'http/1.1']). Empty sends no ALPN.
		ALPN []string
		// MinVersion is the lowest TLS version to accept: "1.0", "1.1", "1.2"
		// or "1.3" (tls10 to tls13 also work). Empty defaults to 1.0.
		MinVersion string
		// MaxVersion is the highest TLS version to offer: "1.0", "1.1", "1.2"
		// or "1.3" (tls10 to tls13 also work). Empty uses the Go default (1.3).
		MaxVersion string
		// VerifyCertificate enables certificate verification (off by default).
		VerifyCertificate bool
		// ClientCertificate is a PEM certificate to present to the server.
		ClientCertificate string
		// ClientKey is the PEM private key for ClientCertificate.
		ClientKey string
	}

	// TLSInfo describes a TLS connection.
	TLSInfo struct {
		// Version is the negotiated version, e.g. "TLS 1.3".
		Version string
		// CipherSuite is the negotiated cipher suite name.
		CipherSuite string
		// ALPN is the negotiated application protocol, empty when none.
		ALPN string
		// ServerName is the server name sent by the client.
		ServerName string
		// Resumed reports whether the session was resumed.
		Resumed bool
		// PeerCertificates is the certificate chain sent by the server, leaf first.
		PeerCertificates []CertificateInfo
	}

	// CertificateInfo describes an X.509 certificate.
	CertificateInfo struct {
		Subject            string
		Issuer             string
		SerialNumber       string
		DNSNames           []string
		IPAddresses        []string
		EmailAddresses     []string
		NotBefore          string
		NotAfter           string
		SignatureAlgorithm string
		PublicKeyAlgorithm string
		IsCA               bool
		// SHA256 is the certificate fingerprint as lowercase hex.
		SHA256 string
		// PEM is the PEM encoded certificate.
		PEM string
	}
)

var tlsVersions = map[string]uint16{
	"10": tls.VersionTLS10,
	"11": tls.VersionTLS11,
	"12": tls.VersionTLS12,
	"13": tls.VersionTLS13,
}

// parseTLSVersion accepts "1.2", "tls12", "TLS1.2" and "TLS 1.2" style names.
func parseTLSVersion(field, value string) (uint16, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	v = strings.TrimPrefix(v, "tls")
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v = strings.ReplaceAll(v, ".", "")
	version, ok := tlsVersions[v]
	if !ok {
		return 0, fmt.Errorf("invalid TLS version %q for %s (expected 1.0, 1.1, 1.2 or 1.3, or tls10 to tls13)", value, field)
	}
	return version, nil
}

// tlsConfigFromOptions builds the client config for address from opts.
func tlsConfigFromOptions(address string, opts TLSOptions) (*tls.Config, error) {
	return buildTLSConfig(dialTargetHost(address), []TLSOptions{opts})
}

// buildTLSConfig returns the TLS configuration for a connection to host.
func buildTLSConfig(host string, options []TLSOptions) (*tls.Config, error) {
	if len(options) > 1 {
		return nil, fmt.Errorf("expected at most one TLS options object, got %d", len(options))
	}
	// scanning targets use self-signed certificates and legacy TLS versions
	config := &tls.Config{
		InsecureSkipVerify: true,             // codeql[go/disabled-certificate-check]
		MinVersion:         tls.VersionTLS10, // codeql[go/insecure-tls]
	}
	if host != "" && net.ParseIP(host) == nil {
		config.ServerName = host
	}
	if len(options) == 0 {
		return config, nil
	}
	o := options[0]
	if o.ServerName != "" {
		config.ServerName = o.ServerName
	}
	if len(o.ALPN) > 0 {
		config.NextProtos = append([]string(nil), o.ALPN...)
	}
	if o.MinVersion != "" {
		v, err := parseTLSVersion("MinVersion", o.MinVersion)
		if err != nil {
			return nil, err
		}
		config.MinVersion = v
	}
	if o.MaxVersion != "" {
		v, err := parseTLSVersion("MaxVersion", o.MaxVersion)
		if err != nil {
			return nil, err
		}
		config.MaxVersion = v
	}
	if config.MaxVersion != 0 && config.MaxVersion < config.MinVersion {
		return nil, fmt.Errorf("TLS MaxVersion is lower than MinVersion")
	}
	if o.VerifyCertificate {
		config.InsecureSkipVerify = false
		if config.ServerName == "" {
			// verification needs a name or an IP to check the certificate against
			config.ServerName = host
		}
	}
	if o.ClientCertificate != "" || o.ClientKey != "" {
		cert, err := tls.X509KeyPair([]byte(o.ClientCertificate), []byte(o.ClientKey))
		if err != nil {
			return nil, fmt.Errorf("invalid client certificate or key: %w", err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	return config, nil
}

// UpgradeTLS starts TLS on an open connection, e.g. after a STARTTLS
// command. All received data must have been read first.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:25');
// conn.Expect('(?m)^220 .*\r\n');                  // greeting, through its last line
// conn.Send('EHLO nuclei\r\n');
// conn.Expect('(?m)^250 .*\r\n');                  // EHLO reply, through its last line
// conn.Send('STARTTLS\r\n');
// const reply = conn.Expect('(?m)^(\\d{3}) .*\r\n');
// if (reply.Groups[0] !== '220') throw 'STARTTLS refused: ' + reply.Match;
// conn.UpgradeTLS();
// log(conn.TLSInfo().Version);
// ```
func (c *NetConn) UpgradeTLS(ctx context.Context, options ...TLSOptions) error {
	if c.conn == nil {
		return errNoConnection
	}
	if _, ok := c.conn.(tlsStater); ok || c.tlsState != nil {
		return fmt.Errorf("connection already uses TLS")
	}
	if len(c.pending) > 0 {
		return fmt.Errorf("%d received bytes have not been read; read them before upgrading to TLS", len(c.pending))
	}
	config, err := buildTLSConfig(c.host, options)
	if err != nil {
		return err
	}
	timeout := c.timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tlsConn := tls.Client(c.conn, config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		// the connection state is unknown after a failed handshake
		_ = c.Close()
		return fmt.Errorf("TLS handshake failed: %w", err)
	}
	c.conn = tlsConn
	c.recordTLSState()
	return nil
}

type tlsStater interface {
	ConnectionState() tls.ConnectionState
}

// TLSInfo returns the negotiated TLS parameters and the server certificates.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.OpenTLS('tcp', 'acme.com:443');
// const info = conn.TLSInfo();
// log(info.Version, info.PeerCertificates[0].Subject, info.PeerCertificates[0].NotAfter);
// ```
func (c *NetConn) TLSInfo() (*TLSInfo, error) {
	if c.conn == nil {
		return nil, errNoConnection
	}
	switch conn := c.conn.(type) {
	case tlsStater:
		state := conn.ConnectionState()
		info := &TLSInfo{
			Version:     tls.VersionName(state.Version),
			CipherSuite: tls.CipherSuiteName(state.CipherSuite),
			ALPN:        state.NegotiatedProtocol,
			ServerName:  state.ServerName,
			Resumed:     state.DidResume,
		}
		for _, cert := range state.PeerCertificates {
			info.PeerCertificates = append(info.PeerCertificates, certificateInfo(cert))
		}
		return info, nil
	case *ztls.Conn:
		// the legacy (zcrypto) fallback used for servers crypto/tls rejects
		state := conn.ConnectionState()
		info := &TLSInfo{
			Version:     tls.VersionName(state.Version),
			CipherSuite: tls.CipherSuiteName(state.CipherSuite),
			ALPN:        state.NegotiatedProtocol,
			ServerName:  state.ServerName,
			Resumed:     state.DidResume,
		}
		for _, zcert := range state.PeerCertificates {
			if zcert == nil {
				continue
			}
			if cert, err := x509.ParseCertificate(zcert.Raw); err == nil {
				info.PeerCertificates = append(info.PeerCertificates, certificateInfo(cert))
			}
		}
		return info, nil
	}
	return nil, fmt.Errorf("connection does not use TLS")
}

func certificateInfo(cert *x509.Certificate) CertificateInfo {
	sum := sha256.Sum256(cert.Raw)
	info := CertificateInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SerialNumber:       cert.SerialNumber.String(),
		DNSNames:           append([]string{}, cert.DNSNames...),
		EmailAddresses:     append([]string{}, cert.EmailAddresses...),
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
		IsCA:               cert.IsCA,
		SHA256:             hex.EncodeToString(sum[:]),
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
	}
	info.IPAddresses = []string{}
	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	return info
}
