package kerberos

import (
	"net"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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

func TestNewKerberosClientFromString(t *testing.T) {
	t.Run("populates nj, executionId, and default realm", func(t *testing.T) {
		vm := goja.New()
		vm.SetContextValue("executionId", "kerberos-test-exec-id")
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		val, err := vm.RunString(`
			NewKerberosClientFromString(` + "`" + `
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = true
` + "`" + `);
		`)
		require.NoError(t, err)

		client, ok := val.Export().(*Client)
		require.True(t, ok, "expected *Client export, got %T", val.Export())
		require.NotNil(t, client)
		require.NotNil(t, client.nj)
		require.NotNil(t, client.Krb5Config)
		require.Equal(t, "EXAMPLE.COM", client.Realm)
		require.Equal(t, "kerberos-test-exec-id", client.nj.ExecutionId())

		// SetConfig should not panic.
		client.SetConfig(&Config{ip: "127.0.0.1", timeout: 1})
	})

	t.Run("falls back to first realm when default_realm is omitted", func(t *testing.T) {
		vm := goja.New()
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		val, err := vm.RunString(`
			NewKerberosClientFromString(` + "`" + `
[realms]
FALLBACK.LOCAL = {
  kdc = kdc.fallback.local:88
}
` + "`" + `);
		`)
		require.NoError(t, err)

		client, ok := val.Export().(*Client)
		require.True(t, ok)
		require.Equal(t, "FALLBACK.LOCAL", client.Realm)
	})

	t.Run("rejects missing, null, non-string, or invalid config argument", func(t *testing.T) {
		vm := goja.New()
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		_, err := vm.RunString(`NewKerberosClientFromString()`)
		require.Error(t, err)

		_, err = vm.RunString(`NewKerberosClientFromString(null)`)
		require.Error(t, err)

		_, err = vm.RunString(`NewKerberosClientFromString(123)`)
		require.Error(t, err)

		_, err = vm.RunString(`NewKerberosClientFromString("[libdefaults]\nkdc_timesync = notabool\n")`)
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to parse krb5 config")
	})

	t.Run("SetConfig with nil throws JS error without nil dereference", func(t *testing.T) {
		vm := goja.New()
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		_, err := vm.RunString(`
			const client = NewKerberosClientFromString("[libdefaults]\ndefault_realm = EXAMPLE.COM\n");
			client.SetConfig(null);
		`)
		require.Error(t, err)
		require.Contains(t, err.Error(), "config cannot be nil")
	})

	t.Run("enforces network policy using bound runtime executionId without nil panic", func(t *testing.T) {
		execID := "kerberos-from-string-lna-test"
		require.NoError(t, protocolstate.Init(&types.Options{
			ExecutionId:                execID,
			RestrictLocalNetworkAccess: true,
			ExcludeTargets:             []string{"127.0.0.1"},
		}))
		t.Cleanup(func() { protocolstate.Close(execID) })

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		_, err := vm.RunString(`
			const client = NewKerberosClientFromString(` + "`" + `
[libdefaults]
default_realm = EXAMPLE.COM
[realms]
EXAMPLE.COM = {
  kdc = 127.0.0.1:88
}
` + "`" + `);
			client.GetServiceTicket("admin", "password", "HTTP/service.example.com");
		`)
		require.Error(t, err)
		require.Contains(t, err.Error(), "blacklisted by network policy")

		// SendToKDC should also recognize the initialized client and enforce Fastdialer policy.
		require.NoError(t, vm.Set("SendToKDC", SendToKDC))
		_, err = vm.RunString(`
			const client2 = NewKerberosClientFromString(` + "`" + `
[libdefaults]
default_realm = EXAMPLE.COM
[realms]
EXAMPLE.COM = {
  kdc = 127.0.0.1:88
}
` + "`" + `);
			SendToKDC(client2, "test-msg");
		`)
		require.Error(t, err)
		require.Contains(t, err.Error(), "denied address found for host")
	})
}
