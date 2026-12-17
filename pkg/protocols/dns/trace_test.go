package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/retryabledns"
)

func serveTraceDNS(t *testing.T, address string, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", address)
	require.NoError(t, err)
	server := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func TestDNSTraceObeysNetworkPolicy(t *testing.T) {
	// The zone of the traced name delegates to a name server on 127.0.0.1.
	// The trace must query it when the policy allows the address, so that the
	// test can see a trace that ignores the policy, and must skip it when the
	// policy denies the address.
	t.Run("allowed", func(t *testing.T) {
		require.NotZero(t, runTraceAgainstLoopbackNameServer(t, nil, false), "trace did not query the allowed name server")
	})
	t.Run("denied", func(t *testing.T) {
		require.Zero(t, runTraceAgainstLoopbackNameServer(t, []string{"127.0.0.1"}, false), "trace queried a denied name server")
	})
}

func runTraceAgainstLoopbackNameServer(t *testing.T, excludeTargets []string, brokenSystemResolver bool) int32 {
	t.Helper()
	var internalHits atomic.Int32
	internal := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		internalHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "internal"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(internal)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	// public stands in for the root servers, the scan resolvers and the system resolver
	public := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		var rr dns.RR
		switch {
		case question.Name == "ns.nuclei-test." && question.Qtype == dns.TypeA:
			rr, _ = dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
		case question.Name == "ns.nuclei-test.":
		case question.Name == "trace.nuclei-test.":
			rr, _ = dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
		default:
			rr, _ = dns.NewRR(question.Name + ` 0 IN TXT "public"`)
		}
		if rr != nil {
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{public}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	previousResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if brokenSystemResolver {
				return nil, errors.New("system resolver must not be used by a trace")
			}
			var d net.Dialer
			return d.DialContext(ctx, "udp", public)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = previousResolver })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.ExcludeTargets = excludeTargets
	options.InternalResolversList = []string{public}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-policy",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType: DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:       "INET",
		Name:        "{{FQDN}}",
		// One retry keeps the client keyed by this test's resolvers, so a
		// client cached by an earlier run cannot point at a closed server.
		Retries:           1,
		Trace:             true,
		TraceMaxRecursion: 5,
	}
	require.NoError(t, request.Compile(executerOpts))

	var event output.InternalEvent
	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	err = request.ExecuteWithResults(input, nil, nil, func(e *output.InternalWrappedEvent) {
		event = e.InternalEvent
	})
	require.NoError(t, err)
	require.Contains(t, event["trace"], "ns.nuclei-test", "trace did not query the root servers")
	return internalHits.Load()
}

// The name servers of a trace are looked up through the scan resolvers, so a
// trace works when the system resolver is unusable or not the one in -r.
func TestDNSTraceResolvesNameServersThroughScanResolvers(t *testing.T) {
	require.NotZero(t, runTraceAgainstLoopbackNameServer(t, nil, true), "trace did not query the name server resolved by the scan resolvers")
}

func TestDNSTraceStopsWhenContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var hits atomic.Int32
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	_, err = trace(ctx, t.Name(), &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, 5)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, hits.Load(), "a canceled trace still queried name servers")
}

func TestTraceReferralNameServersIncludesAuthorityNS(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("trace.nuclei-test.", dns.TypeTXT)
	rr, err := dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
	require.NoError(t, err)
	m.Ns = append(m.Ns, rr)

	names := traceReferralNameServers(&retryabledns.DNSData{RawResp: m})
	require.Equal(t, []string{"ns.nuclei-test"}, names)
}

func TestDNSTraceDepthOneQueriesOnce(t *testing.T) {
	var hits atomic.Int32
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "answer"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	traceData, err := trace(context.Background(), t.Name(), &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, 1)
	require.NoError(t, err)
	require.Equal(t, int32(1), hits.Load(), "a depth of 1 did not send a query")
	require.Len(t, traceData.DNSData, 1)
}

func TestDNSTraceFollowsAuthorityReferral(t *testing.T) {
	var internalHits atomic.Int32
	internal := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		internalHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "internal"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(internal)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	public := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == "ns.nuclei-test." && question.Qtype == dns.TypeA:
			rr, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "trace.nuclei-test.":
			rr, _ := dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Ns = append(m.Ns, rr)
		}
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{public}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.New([]string{public}, 1)
	require.NoError(t, err)

	traceData, err := trace(context.Background(), t.Name(), &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, 2)
	require.NoError(t, err)
	require.NotZero(t, internalHits.Load(), "trace did not follow the authority referral")
	require.Len(t, traceData.DNSData, 2)
}

// Every server of a zone answers with the same delegation, so the referral
// arrives once per response. Each name server name must be looked up once, not
// once per response: N servers repeating one referral used to cost N lookups.
func TestDNSTraceResolvesARepeatedReferralOnce(t *testing.T) {
	var nsLookups atomic.Int32
	server := func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == "ns.nuclei-test." && question.Qtype == dns.TypeA:
			nsLookups.Add(1)
			rr, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "trace.nuclei-test.":
			rr, _ := dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Ns = append(m.Ns, rr)
		}
		_ = w.WriteMsg(m)
	}
	first := serveTraceDNS(t, "127.0.0.1:0", server)
	second := serveTraceDNS(t, "127.0.0.1:0", server)

	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{first, second}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	client, err := retryabledns.New([]string{first, second}, 1)
	require.NoError(t, err)

	_, err = trace(context.Background(), t.Name(), &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, nsLookups.Load(), "the repeated referral name was looked up once per response")
}
