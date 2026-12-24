package kerberos

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSplitController(t *testing.T) {
	tests := []struct {
		controller string
		host       string
		port       string
		kdc        string
	}{
		{"dc.acme.com", "dc.acme.com", "88", "dc.acme.com:88"},
		{"dc.acme.com:8888", "dc.acme.com", "8888", "dc.acme.com:8888"},
		{"192.0.2.10", "192.0.2.10", "88", "192.0.2.10:88"},
		{"192.0.2.10:88", "192.0.2.10", "88", "192.0.2.10:88"},
		{"2001:db8::10", "2001:db8::10", "88", "[2001:db8::10]:88"},
		{"[2001:db8::10]", "2001:db8::10", "88", "[2001:db8::10]:88"},
		{"[2001:db8::10]:8888", "2001:db8::10", "8888", "[2001:db8::10]:8888"},
		{"dc.acme.com:", "dc.acme.com", "88", "dc.acme.com:88"},
		{"[2001:db8::10]:", "2001:db8::10", "88", "[2001:db8::10]:88"},
	}
	for _, tt := range tests {
		t.Run(tt.controller, func(t *testing.T) {
			host, port := splitController(tt.controller)
			require.Equal(t, tt.host, host)
			require.Equal(t, tt.port, port)
			require.Equal(t, tt.kdc, net.JoinHostPort(host, port))
		})
	}
}
