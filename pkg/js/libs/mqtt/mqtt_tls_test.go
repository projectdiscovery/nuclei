package mqtt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// selfSignedConfig returns a TLS server config with a throwaway certificate.
func selfSignedConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mqtt.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func startMockTLSBroker(t *testing.T) int {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go handleMockClient(conn)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// TestConnectOverTLS pins the single TLS path: ConnectOptions.TLS.
func TestConnectOverTLS(t *testing.T) {
	execID := "mqtt-tls-test"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	ctx := context.WithValue(context.Background(), "executionId", execID) //nolint:staticcheck

	tlsPort := startMockTLSBroker(t)

	client := &Client{}
	t.Cleanup(func() { _ = client.Close() })
	res, err := client.Connect(ctx, "127.0.0.1", tlsPort, &ConnectOptions{TLS: true})
	require.NoError(t, err)
	require.True(t, res.Success, "a broker behind TLS must accept a TLS connect")

	// without the option the plaintext CONNECT cannot complete the handshake
	plain := &Client{}
	res, err = plain.Connect(ctx, "127.0.0.1", tlsPort, &ConnectOptions{Timeout: 2})
	require.Error(t, err)
	require.False(t, res.Success)
}
