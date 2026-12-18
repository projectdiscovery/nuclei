package protocolstate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateDialAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		address string
		wantErr bool
		wantMsg string
	}{
		{name: "valid ipv4", address: "127.0.0.1:80", wantErr: false},
		{name: "valid hostname", address: "example.com:443", wantErr: false},
		{name: "ipv6 with port", address: "[::1]:8080", wantErr: false},
		{name: "empty port after colon", address: "example.com:", wantErr: true, wantMsg: "empty port"},
		{name: "explicit port zero", address: "example.com:0", wantErr: true, wantMsg: "port 0"},
		{name: "ipv6 empty port", address: "[::1]:", wantErr: true, wantMsg: "empty port"},
		{name: "ipv6 port zero", address: "[::1]:0", wantErr: true, wantMsg: "port 0"},
		// SplitHostPort failure (no colon) is left to the dialer; not rejected here.
		{name: "no port separator", address: "example.com", wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateDialAddress(tt.address)
			if tt.wantErr {
				require.ErrorContains(t, err, tt.wantMsg)
				return
			}
			require.NoError(t, err)
		})
	}
}
