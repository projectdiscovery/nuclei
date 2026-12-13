package protocolstate

import (
	"testing"

	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestIsValidHost(t *testing.T) {
	opts := &types.Options{
		ExecutionId: "test-exec-id",
	}

	np, err := networkpolicy.New(networkpolicy.Options{
		DenyList: []string{"127.0.0.1"},
	})
	require.NoError(t, err)

	d := &Dialers{
		NetworkPolicy:  np,
		ExcludeTargets: []string{"192.168.1.50"},
	}
	err = dialers.Set(opts.ExecutionId, d)
	require.NoError(t, err)
	defer dialers.Delete(opts.ExecutionId)

	// Allowed remote hosts
	require.True(t, isValidHost(opts, "http://example.com"))
	require.True(t, isValidHost(opts, "https://example.com"))
	require.True(t, isValidHost(opts, "ws://example.com:9999"))
	require.True(t, isValidHost(opts, "wss://example.com:9999"))

	// Blocked hosts (127.0.0.1 in DenyList)
	require.False(t, isValidHost(opts, "http://127.0.0.1:8080"))
	require.False(t, isValidHost(opts, "https://127.0.0.1:8443"))
	require.False(t, isValidHost(opts, "ws://127.0.0.1:9999"))
	require.False(t, isValidHost(opts, "wss://127.0.0.1:9999"))

	// Blocked IPv4-mapped IPv6 forms of 127.0.0.1
	require.False(t, isValidHost(opts, "http://[::ffff:127.0.0.1]:8080"))
	require.False(t, isValidHost(opts, "https://[::ffff:127.0.0.1]:8443"))
	require.False(t, isValidHost(opts, "http://[::ffff:7f00:1]:8080"))
	require.False(t, isValidHost(opts, "http://[0:0:0:0:0:ffff:127.0.0.1]:8080"))
	require.False(t, isValidHost(opts, "http://[0000:0000:0000:0000:0000:ffff:7f00:0001]:8080"))
	require.False(t, isValidHost(opts, "ws://[::ffff:127.0.0.1]:9999"))

	// Blocked hosts via ExcludeTargets (IPv4 and IPv4-mapped IPv6)
	require.False(t, isValidHost(opts, "http://192.168.1.50:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:192.168.1.50]:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:c0a8:132]:8080"))

	require.True(t, IsHostAllowed(opts.ExecutionId, "ws://example.com:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "ws://127.0.0.1:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "ws://[::ffff:127.0.0.1]:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "http://[::ffff:192.168.1.50]:8080"))
}

func TestIsHostAllowedMappedFormOfAllowListedIP(t *testing.T) {
	const executionID = "test-allow-mapped"
	opts := &types.Options{ExecutionId: executionID}

	np, err := networkpolicy.New(networkpolicy.Options{
		AllowList: []string{"203.0.113.10"},
		DenyList:  []string{"127.0.0.1"},
	})
	require.NoError(t, err)

	err = dialers.Set(executionID, &Dialers{NetworkPolicy: np})
	require.NoError(t, err)
	defer dialers.Delete(executionID)

	require.True(t, isValidHost(opts, "http://203.0.113.10"))
	require.True(t, isValidHost(opts, "http://[::ffff:203.0.113.10]"))
	require.True(t, isValidHost(opts, "http://[::ffff:cb00:710a]:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:127.0.0.1]"))
	require.False(t, isValidHost(opts, "http://198.51.100.1"))
}

func TestCanonicalizeHost_IPv4MappedIPv6(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":                                "127.0.0.1",
		"127.0.0.1:8080":                           "127.0.0.1:8080",
		"::ffff:127.0.0.1":                         "127.0.0.1",
		"[::ffff:127.0.0.1]":                       "127.0.0.1",
		"[::ffff:127.0.0.1]:8080":                  "127.0.0.1:8080",
		"::ffff:7f00:1":                            "127.0.0.1",
		"[::ffff:7f00:1]:8443":                     "127.0.0.1:8443",
		"0:0:0:0:0:ffff:127.0.0.1":                 "127.0.0.1",
		"0000:0000:0000:0000:0000:ffff:7f00:0001": "127.0.0.1",
		"example.com":                              "example.com",
		"example.com:443":                          "example.com:443",
		"::1":                                      "::1",
		"[::1]:8080":                               "[::1]:8080",
	}

	for input, expected := range cases {
		require.Equal(t, expected, CanonicalizeHost(input), "input: %s", input)
	}
}

func TestSetupHeadlessNetworkPolicy_Nil(t *testing.T) {
	require.NoError(t, SetupHeadlessNetworkPolicy(nil, nil))
	require.NoError(t, SetupHeadlessNetworkPolicy(&types.Options{}, nil))
}

func TestIsHostAllowedHostnameRulesAndProxyOnly(t *testing.T) {
	excludes := []string{"example.com", "excluded.test", `^regex\.example$`, "bücher.example", "xn--mnchen-3ya.example"}
	var denyList []string
	for _, target := range excludes {
		denyList = append(denyList, excludeHostRules(target)...)
	}
	np, err := networkpolicy.New(networkpolicy.Options{DenyList: denyList})
	require.NoError(t, err)
	execID := t.Name()
	require.NoError(t, dialers.Set(execID, &Dialers{NetworkPolicy: np, ExcludeTargets: excludes}))
	t.Cleanup(func() { dialers.Delete(execID) })

	for _, denied := range []string{
		"http://example.com",
		"http://example.com.",
		"http://example.com..",
		"http://.example.com",
		"http://sub.example.com",
		"http://excluded.test",
		"http://sub.excluded.test",
		"http://_SUB.excluded.test",
		"http://excluded.test.",
		"http://regex.example",
		"http://regex.example.",
		"http://regex.example。",
		"http://regex.example..",
		"http://.regex.example",
		"http://。example.com",
		"http://a。。example.test",
		"http://bücher.example",
		"http://bu\u0308cher.example",
		"http://xn--bcher-kva.example",
		"http://münchen.example",
	} {
		require.False(t, IsHostAllowed(execID, denied), "expected denied: %s", denied)
	}
	for _, allowed := range []string{
		"http://notexcluded.test",
		"http://sub.regex.example",
		"http://proxy-only.invalid",
	} {
		require.True(t, IsHostAllowed(execID, allowed), "expected allowed without IP policy: %s", allowed)
	}

	// Hostname AllowList rules must be enforced with DenyList taking precedence.
	allowNP, err := networkpolicy.New(networkpolicy.Options{
		AllowList: []string{`(?i)(^|\.)allowed\.test$`},
		DenyList:  []string{`(?i)^deny\.allowed\.test$`},
	})
	require.NoError(t, err)
	allowExec := t.Name() + "-allow"
	require.NoError(t, dialers.Set(allowExec, &Dialers{NetworkPolicy: allowNP}))
	t.Cleanup(func() { dialers.Delete(allowExec) })

	require.True(t, IsHostAllowed(allowExec, "http://ok.allowed.test"))
	lookup, ok := validatePolicyHost(allowNP, "ok.allowed.test.")
	require.True(t, ok)
	require.Equal(t, "ok.allowed.test.", lookup, "absolute FQDN must keep trailing root dot for DNS lookup")
	lookupFullwidth, ok := validatePolicyHost(allowNP, "ok.allowed.test。")
	require.True(t, ok)
	require.Equal(t, "ok.allowed.test.", lookupFullwidth, "fullwidth root dot must normalize to ASCII root dot for DNS lookup")
	require.False(t, IsHostAllowed(allowExec, "http://.ok.allowed.test"))
	require.False(t, IsHostAllowed(allowExec, "http://ok.allowed.test.."))
	require.False(t, IsHostAllowed(allowExec, "http://deny.allowed.test"))
	require.False(t, IsHostAllowed(allowExec, "http://deny.allowed.test."))
	require.False(t, IsHostAllowed(allowExec, "http://example.com"), "AllowList must reject non-matching resolvable hosts")

	// When both hostname rules and IP rules (-lna) are active, hostname deny rules,
	// mapped metadata IPs, IPv6 zone literals, and legacy IPv4 shorthand must all be rejected.
	lnaDeny := append([]string{}, excludeHostRules("example.com")...)
	lnaDeny = append(lnaDeny, networkpolicy.DefaultIPv4DenylistRanges...)
	lnaDeny = append(lnaDeny, networkpolicy.DefaultIPv6DenylistRanges...)
	lnaDeny = append(lnaDeny, "::/128")
	lnaDeny = append(lnaDeny, mappedDenyRanges(lnaDeny)...)
	lnaNP, err := networkpolicy.New(networkpolicy.Options{DenyList: lnaDeny})
	require.NoError(t, err)
	lnaExec := t.Name() + "-lna"
	require.NoError(t, dialers.Set(lnaExec, &Dialers{NetworkPolicy: lnaNP, ExcludeTargets: []string{"example.com", "fe80::1"}}))
	t.Cleanup(func() { dialers.Delete(lnaExec) })

	require.False(t, IsHostAllowed(lnaExec, "http://example.com."), "trailing-dot excluded host must be denied with -lna")
	require.False(t, IsHostAllowed(lnaExec, "http://sub.example.com"), "excluded subdomain must be denied with -lna")
	require.False(t, IsHostAllowed(lnaExec, "http://[::ffff:169.254.169.254]"), "IPv4-mapped metadata IP must be denied under -lna")
	require.False(t, IsHostAllowed(lnaExec, "http://[fe80::1%25eth0]:8080"), "IPv6 zone literal must be denied")
	require.False(t, IsHostAllowed(lnaExec, "http://127.1/"), "legacy IPv4 shorthand must be denied under -lna")
	require.False(t, IsHostAllowed(lnaExec, "http://missing.invalid"), "unresolved host must fail closed under IP policy")
	require.True(t, IsHostAllowed(lnaExec, "http://93.184.216.34"))
}
