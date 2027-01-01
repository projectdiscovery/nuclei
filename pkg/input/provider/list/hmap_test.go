package list

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/hmap/filekv"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/expand"
	"github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

func TestSetItemDedupDoesNotConsumePatternCap(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(1),
	}
	t.Cleanup(input.Close)
	add := func(raw string) {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}
	add("http://acme.test/user/1")
	add("http://ACME.test/user/1")
	add("http://acme.test/user/2")
	add("http://acme.test/admin")

	require.Equal(t, int64(1), input.dupeCount)
	require.Equal(t, int64(1), input.patternSkippedCount)
	require.Equal(t, int64(0), input.skippedCount)
	require.Equal(t, int64(2), input.inputCount)
}

func TestSetItemKeepsTheSuppliedTarget(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
	}
	t.Cleanup(input.Close)
	add := func(raw string) {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}
	add("http://ACME.test/page/")
	add("http://acme.test/page?utm_source=news")

	require.Equal(t, int64(1), input.dupeCount)
	require.Equal(t, int64(1), input.inputCount)
	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	require.Equal(t, []string{"http://ACME.test/page/"}, got)
}

func TestSetItemWithoutNormalizationKeepsCaseVariants(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: false,
		patterns:      normalize.NewFingerprinter(0),
	}
	t.Cleanup(input.Close)
	for _, raw := range []string{"http://ACME.test/page", "http://acme.test/page"} {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}
	require.Equal(t, int64(0), input.dupeCount)
	require.Equal(t, int64(2), input.inputCount)
}

func Test_expandCIDR(t *testing.T) {
	tests := []struct {
		cidr     string
		expected []string
	}{
		{
			cidr:     "173.0.84.0/30",
			expected: []string{"173.0.84.0", "173.0.84.1", "173.0.84.2", "173.0.84.3"},
		}, {
			cidr:     "104.154.124.0/29",
			expected: []string{"104.154.124.0", "104.154.124.1", "104.154.124.2", "104.154.124.3", "104.154.124.4", "104.154.124.5", "104.154.124.6", "104.154.124.7"},
		},
	}
	for _, tt := range tests {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.Nil(t, err, "could not create temporary input file")
		input := &ListInputProvider{hostMap: hm}

		ips, err := expand.CIDR(tt.cidr)
		require.NoError(t, err)
		input.addTargets("", ips, nil)
		// scan
		got := []string{}
		input.hostMap.Scan(func(k, _ []byte) error {
			metainput := contextargs.NewMetaInput()
			if err := metainput.Unmarshal(string(k)); err != nil {
				return err
			}
			got = append(got, metainput.Input)
			return nil
		})
		require.ElementsMatch(t, tt.expected, got, "could not get correct cidrs")
		input.Close()
	}
}

type mockDnsHandler struct{}

func (m *mockDnsHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := dns.Msg{}
	msg.SetReply(r)
	switch r.Question[0].Qtype {
	case dns.TypeA:
		msg.Authoritative = true
		domain := msg.Question[0].Name
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("128.199.158.128"),
		})
	case dns.TypeAAAA:
		msg.Authoritative = true
		domain := msg.Question[0].Name
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: domain, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.ParseIP("2400:6180:0:d0::91:1001"),
		})
	}
	_ = w.WriteMsg(&msg)
}

func Test_scanallips_normalizeStoreInputValue(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	resolverAddr := pc.LocalAddr().String()

	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc,
		Handler:    &mockDnsHandler{},
		NotifyStartedFunc: func() {
			close(started)
		},
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})

	select {
	case <-started:
	case err := <-serveErr:
		require.NoError(t, err, "dns mock server failed to start")
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for dns mock server")
	}

	defaultOpts := types.DefaultOptions()
	defaultOpts.InternalResolversList = []string{resolverAddr}
	_ = protocolstate.Init(defaultOpts)
	type testcase struct {
		hostname string
		ipv4     bool
		ipv6     bool
		expected []string
	}
	tests := []testcase{
		{
			hostname: "scanme.sh",
			ipv4:     true,
			expected: []string{"128.199.158.128"},
		}, {
			hostname: "scanme.sh",
			ipv6:     true,
			expected: []string{"2400:6180:0:d0::91:1001"},
		},
	}
	// add extra edge cases
	urls := []string{
		"https://scanme.sh/",
		"http://scanme.sh",
		"https://scanme.sh:443/",
		"https://scanme.sh:443/somepath",
		"http://scanme.sh:80/?with=param",
		"scanme.sh/home",
		"scanme.sh",
	}
	resolvedIps := []string{"128.199.158.128", "2400:6180:0:d0::91:1001"}

	for _, v := range urls {
		tests = append(tests, testcase{
			hostname: v,
			ipv4:     true,
			ipv6:     true,
			expected: resolvedIps,
		})
	}
	for _, tt := range tests {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.Nil(t, err, "could not create temporary input file")
		input := &ListInputProvider{
			hostMap: hm,
			ipOptions: &ipOptions{
				ScanAllIPs: true,
				IPV4:       tt.ipv4,
				IPV6:       tt.ipv6,
			},
		}

		input.Set(defaultOpts.ExecutionId, tt.hostname)
		// scan
		got := []string{}
		input.hostMap.Scan(func(k, v []byte) error {
			metainput := contextargs.NewMetaInput()
			if err := metainput.Unmarshal(string(k)); err != nil {
				return err
			}
			got = append(got, metainput.CustomIP)
			return nil
		})
		require.ElementsMatchf(t, tt.expected, got, "could not get correct ips for hostname %v", tt.hostname)
		input.Close()
	}

	// -mup 1 keeps the url on each ip, as every ip is a server of its own
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:   hm,
		ipOptions: &ipOptions{ScanAllIPs: true, IPV4: true, IPV6: true},
		patterns:  normalize.NewFingerprinter(1),
	}
	defer input.Close()
	input.Set(defaultOpts.ExecutionId, "https://scanme.sh/user/1")
	input.Set(defaultOpts.ExecutionId, "https://scanme.sh/user/2")
	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input+" "+value.CustomIP)
		return true
	})
	require.ElementsMatch(t, []string{"https://scanme.sh/user/1 128.199.158.128", "https://scanme.sh/user/1 2400:6180:0:d0::91:1001"}, got)
}

func Test_expandASNInputValue(t *testing.T) {
	// skip this test if pdcp keys are not present
	h := pdcp.PDCPCredHandler{}
	creds, err := h.GetCreds()
	if err != nil || creds == nil || creds.APIKey == "" {
		t.Logf("Skipping asnmap test as pdcp keys are not present")
		t.SkipNow()
	}
	tests := []struct {
		asn                string
		expectedOutputFile string
	}{
		{
			asn:                "AS14421",
			expectedOutputFile: "tests/AS14421.txt",
		},
		{
			asn:                "AS134029",
			expectedOutputFile: "tests/AS134029.txt",
		},
	}
	for _, tt := range tests {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.Nil(t, err, "could not create temporary input file")
		input := &ListInputProvider{hostMap: hm}
		// get the IP addresses for ASN number
		ips, err := expand.ASN(tt.asn, nil)
		var lookupErr *expand.LookupError
		if errors.As(err, &lookupErr) {
			// the lookup talks to asnmap, and the credentials above only prove it
			// is configured: an outage or a rate limit is not this test's failure
			t.Skipf("Skipping asnmap test as the lookup failed: %v", err)
		}
		// anything else is a defect in the expansion and fails the test
		require.NoError(t, err)
		input.addTargets("", ips, nil)
		// scan the hmap
		got := []string{}
		input.hostMap.Scan(func(k, v []byte) error {
			metainput := contextargs.NewMetaInput()
			if err := metainput.Unmarshal(string(k)); err != nil {
				return err
			}
			got = append(got, metainput.Input)
			return nil
		})
		if len(got) == 0 {
			// asnmap server is down
			t.SkipNow()
		}
		// read the expected IPs from the file
		fileContent, err := os.ReadFile(tt.expectedOutputFile)
		require.Nil(t, err, "could not read the expectedOutputFile file")

		items := strings.Split(strings.ReplaceAll(string(fileContent), "\r\n", "\n"), "\n")

		require.ElementsMatch(t, items, got, "could not get correct ips")
	}
}

func TestStreamModeAppliesExcludedHosts(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)

	fkvOptions := filekv.DefaultOptions
	fkvOptions.MaxItems = DefaultMaxDedupeItemsCount
	fkvOptions.Path = filepath.Join(t.TempDir(), "input-stream")
	stream, err := filekv.Open(fkvOptions)
	require.NoError(t, err)

	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		excludedHosts: make(map[string]struct{}),
		hostMapStream: stream,
	}
	t.Cleanup(input.Close)

	add := func(raw string) {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}
	add("http://192.0.2.10/")
	add("http://192.0.2.20/")

	input.Del("", "192.0.2.10")
	require.Equal(t, int64(1), input.excludedCount)
	require.Equal(t, int64(1), input.Count())

	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	require.Equal(t, []string{"http://192.0.2.20/"}, got)
}

// TestAddInputReportsAnASNThatCannotBeExpanded pins the target case: an ASN
// that resolves to nothing used to vanish, and the run reported success having
// scanned no target at all.
func TestAddInputReportsAnASNThatCannotBeExpanded(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		// the lookup is answered by the test, so the case does not depend on
		// the service being reachable or on a key being configured
		asnResolver: func(string) ([]*net.IPNet, error) { return nil, errors.New("lookup failed") },
	}
	t.Cleanup(input.Close)

	err = input.addInput("exec", "AS0")
	require.Error(t, err, "an ASN that cannot be expanded must fail the run, not scan nothing")
	require.Contains(t, err.Error(), "AS0")
}

// TestAddInputReportsAnASNThatResolvesToNoRange pins the other failure: the
// lookup answered and the answer held no range, which is a defect in the input
// rather than an unavailable service, so it fails the run instead of skipping.
func TestAddInputReportsAnASNThatResolvesToNoRange(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		asnResolver:   func(string) ([]*net.IPNet, error) { return nil, nil },
	}
	t.Cleanup(input.Close)

	err = input.addInput("exec", "AS0")
	require.Error(t, err, "an ASN that resolves to no range must fail the run")
	require.Contains(t, err.Error(), "no range")
}

// TestInitializeInputSourcesReportsAnExcludedASNThatCannotBeResolved pins the
// exclusion case: an exclusion that resolves to nothing excluded nothing, so
// the scan ran against the hosts it was told to leave alone.
func TestInitializeInputSourcesReportsAnExcludedASNThatCannotBeResolved(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		excludedHosts: make(map[string]struct{}),
		asnResolver:   func(string) ([]*net.IPNet, error) { return nil, errors.New("lookup failed") },
	}
	t.Cleanup(input.Close)

	err = input.initializeInputSources(&Options{Options: &types.Options{ExcludeTargets: []string{"AS0"}}})
	require.Error(t, err, "an exclusion that cannot be resolved must be reported, not silently dropped")
	require.Contains(t, err.Error(), "AS0")
}
