package kerberos

import (
	"errors"
	"net"
	"testing"

	kconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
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

	t.Run("normalizes portless IPv6 KDC entries to port 88", func(t *testing.T) {
		vm := goja.New()
		require.NoError(t, vm.Set("NewKerberosClientFromString", NewKerberosClientFromString))

		val, err := vm.RunString(`
			NewKerberosClientFromString(` + "`" + `
[libdefaults]
default_realm = EXAMPLE.COM
[realms]
EXAMPLE.COM = {
  kdc = [2001:db8::10]
  kdc = 2001:db8::11
  kdc = [2001:db8::12]:8888
}
` + "`" + `);
		`)
		require.NoError(t, err)

		client, ok := val.Export().(*Client)
		require.True(t, ok)
		require.Len(t, client.Krb5Config.Realms, 1)
		require.Equal(t, []string{
			"[2001:db8::10]:88",
			"[2001:db8::11]:88",
			"[2001:db8::12]:8888",
		}, client.Krb5Config.Realms[0].KDC)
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

func TestServiceTicketConfigNetworkPolicy(t *testing.T) {
	execID := "kerberos-service-ticket-policy-test"
	require.NoError(t, protocolstate.Init(&types.Options{
		ExecutionId:                execID,
		RestrictLocalNetworkAccess: true,
		ExcludeTargets:             []string{"127.0.0.1"},
	}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	t.Run("pins validated UDP-only KDCs and disables further DNS lookups", func(t *testing.T) {
		cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = true
`)
		require.NoError(t, err)

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "EXAMPLE.COM"}

		effective, err := c.serviceTicketConfig(execID, func(realm string, tcp bool) (int, map[int]string, error) {
			require.Equal(t, "EXAMPLE.COM", realm)
			if tcp {
				return 0, nil, errors.New("no tcp srv")
			}
			return 1, map[int]string{1: "93.184.216.34:88"}, nil
		})
		require.NoError(t, err)
		require.False(t, effective.LibDefaults.DNSLookupKDC)
		require.True(t, c.Krb5Config.LibDefaults.DNSLookupKDC, "caller config must not be mutated")

		// Active realm uses pinned validated KDCs.
		_, kdcs, err := effective.GetKDCs("EXAMPLE.COM", false)
		require.NoError(t, err)
		require.Equal(t, map[int]string{1: "93.184.216.34:88"}, kdcs)

		// Unconfigured referral realm fails closed instead of running DNS lookup.
		_, _, err = effective.GetKDCs("REFERRAL.INTERNAL", true)
		require.Error(t, err)
		require.Contains(t, err.Error(), "no KDCs defined in configuration")
	})

	t.Run("static realm disables DNS lookup for unconfigured referrals while keeping configured realms", func(t *testing.T) {
		cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = REALM-A.EXAMPLE
dns_lookup_kdc = true
[realms]
REALM-A.EXAMPLE = {
  kdc = 93.184.216.34:88
}
REALM-B.EXAMPLE = {
  kdc = 93.184.216.35:88
}
`)
		require.NoError(t, err)

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "REALM-A.EXAMPLE"}

		effective, err := c.serviceTicketConfig(execID, func(string, bool) (int, map[int]string, error) {
			t.Fatal("should not run discovery when static KDCs are present")
			return 0, nil, nil
		})
		require.NoError(t, err)
		require.False(t, effective.LibDefaults.DNSLookupKDC)

		// Configured referral realm still resolves to its validated static KDC.
		_, kdcs, err := effective.GetKDCs("REALM-B.EXAMPLE", true)
		require.NoError(t, err)
		require.Equal(t, map[int]string{1: "93.184.216.35:88"}, kdcs)

		// Unconfigured referral realm fails closed.
		_, _, err = effective.GetKDCs("UNCONFIGURED.INTERNAL", true)
		require.Error(t, err)
	})

	t.Run("fails immediately when discovery fails instead of allowing unchecked retries", func(t *testing.T) {
		cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = true
`)
		require.NoError(t, err)

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "EXAMPLE.COM"}

		effective, err := c.serviceTicketConfig(execID, func(string, bool) (int, map[int]string, error) {
			return 0, nil, errors.New("dns lookup failed")
		})
		require.Nil(t, effective)
		require.ErrorContains(t, err, "dns lookup failed")
	})

	t.Run("duplicate realm block uses last block matching gokrb5 GetKDCs", func(t *testing.T) {
		cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = true
[realms]
EXAMPLE.COM = {
  kdc = 93.184.216.34:88
}
EXAMPLE.COM = {
  default_domain = example.com
}
`)
		require.NoError(t, err)

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "EXAMPLE.COM"}

		effective, err := c.serviceTicketConfig(execID, func(realm string, tcp bool) (int, map[int]string, error) {
			require.Equal(t, "EXAMPLE.COM", realm)
			return 1, map[int]string{1: "93.184.216.35:88"}, nil
		})
		require.NoError(t, err)
		require.False(t, effective.LibDefaults.DNSLookupKDC)

		_, kdcs, err := effective.GetKDCs("EXAMPLE.COM", true)
		require.NoError(t, err)
		require.Equal(t, map[int]string{1: "93.184.216.35:88"}, kdcs)
	})

	t.Run("blocks blacklisted KDC returned by discovery", func(t *testing.T) {
		cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = true
`)
		require.NoError(t, err)

		vm := goja.New()
		vm.SetContextValue("executionId", execID)
		c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "EXAMPLE.COM"}

		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_, _ = c.serviceTicketConfig(execID, func(string, bool) (int, map[int]string, error) {
				return 1, map[int]string{1: "127.0.0.1:88"}, nil
			})
		}()
		require.NotNil(t, recovered)
		val, ok := recovered.(goja.Value)
		require.True(t, ok, "expected goja.Value panic, got %T", recovered)
		require.Contains(t, val.String(), "blacklisted by network policy")
	})
}

func TestSendToKDCReturnsDiscoveryErrorsWithoutPanic(t *testing.T) {
	cfg, err := kconfig.NewFromString(`
[libdefaults]
default_realm = EXAMPLE.COM
dns_lookup_kdc = false
`)
	require.NoError(t, err)

	vm := goja.New()
	c := &Client{nj: utils.NewNucleiJS(vm), Krb5Config: cfg, Realm: "EXAMPLE.COM"}

	// Neither sendToKDCTcp nor SendToKDC should panic on discovery failure,
	// allowing SendToKDC to fall through to UDP fallback cleanly.
	_, err = sendToKDCTcp(c, "test-msg")
	require.ErrorContains(t, err, "error getting KDCs")

	_, err = SendToKDC(c, "test-msg")
	require.ErrorContains(t, err, "error getting KDCs")
}
