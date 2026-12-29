package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
)

// traceExecution returns an initialized execution id, so the network policy
// check on each name server has state to judge it by.
func traceExecution(t *testing.T) string {
	t.Helper()
	id := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: id}))
	t.Cleanup(func() { protocolstate.Close(id) })
	return id
}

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
		require.NotZero(t, runTraceAgainstLoopbackNameServer(t, traceSetup{}).delegatedHits, "trace did not query the allowed name server")
	})
	t.Run("denied", func(t *testing.T) {
		require.Zero(t, runTraceAgainstLoopbackNameServer(t, traceSetup{excludeTargets: []string{"127.0.0.1"}}).delegatedHits, "trace queried a denied name server")
	})
}

// traceRun is what a test can see of one trace run through the loopback name
// servers: how often the delegated name server was queried, and the event the
// request produced.
type traceRun struct {
	delegatedHits int32
	event         output.InternalEvent
}

// traceSetup describes the trace a test runs. The zero value asks for {{FQDN}}
// on the input trace.nuclei-test, whose zone delegates to a name server on
// 127.0.0.1.
type traceSetup struct {
	// excludeTargets and brokenSystemResolver are the conditions the trace runs
	// under.
	excludeTargets       []string
	brokenSystemResolver bool
	// delegatedName is the name the public servers delegate to the loopback
	// name server, with its trailing dot. Empty means trace.nuclei-test.
	delegatedName string
	// requestName is the name the template asks for. Empty means {{FQDN}}.
	requestName string
}

func runTraceAgainstLoopbackNameServer(t *testing.T, setup traceSetup) traceRun {
	t.Helper()
	delegatedName := setup.delegatedName
	if delegatedName == "" {
		delegatedName = "trace.nuclei-test."
	}
	requestName := setup.requestName
	if requestName == "" {
		requestName = "{{FQDN}}"
	}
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
		case question.Name == delegatedName:
			rr, _ = dns.NewRR(delegatedName + " 0 IN NS ns.nuclei-test.")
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
			if setup.brokenSystemResolver {
				return nil, errors.New("system resolver must not be used by a trace")
			}
			var d net.Dialer
			return d.DialContext(ctx, "udp", public)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = previousResolver })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.ExcludeTargets = setup.excludeTargets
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
		Name:        requestName,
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
	require.Contains(t, event["trace"], strings.TrimSuffix(delegatedName, "."), "trace did not query the root servers")
	return traceRun{delegatedHits: internalHits.Load(), event: event}
}

// The name servers of a trace are looked up through the scan resolvers, so a
// trace works when the system resolver is unusable or not the one in -r.
func TestDNSTraceResolvesNameServersThroughScanResolvers(t *testing.T) {
	require.NotZero(t, runTraceAgainstLoopbackNameServer(t, traceSetup{brokenSystemResolver: true}).delegatedHits, "trace did not query the name server resolved by the scan resolvers")
}

// A template can query a name other than the input it runs on. The trace has
// to follow the name the request asks for, the same name its response and its
// question field describe, not the input host.
func TestDNSTraceFollowsTheQueriedName(t *testing.T) {
	run := runTraceAgainstLoopbackNameServer(t, traceSetup{
		delegatedName: "_dmarc.nuclei-test.",
		requestName:   "_dmarc.nuclei-test",
	})
	require.Contains(t, run.event["question"], "_dmarc.nuclei-test", "the request did not query the name of the template")
	require.Contains(t, run.event["trace"], "_dmarc.nuclei-test", "the trace followed the input host instead of the queried name")
	require.NotZero(t, run.delegatedHits, "the trace did not follow the delegation of the queried name")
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

	_, err = trace(ctx, t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 5)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, hits.Load(), "a canceled trace still queried name servers")
}

func TestReferralNameServersIncludesAuthorityNS(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("trace.nuclei-test.", dns.TypeTXT)
	rr, err := dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
	require.NoError(t, err)
	m.Ns = append(m.Ns, rr)

	// dev reads the delegation from the authority section, so the name server
	// of a referral is found there and the trailing dot is trimmed.
	require.Equal(t, []string{"ns.nuclei-test"}, referralNameServers(m))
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

	traceData, err := trace(context.Background(), t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 1)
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

	traceData, err := trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 2)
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

	// one round: both servers answer, each with the same delegation
	_, err = trace(context.Background(), t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, nsLookups.Load(), "the repeated referral name was looked up once per round")
}

// A target can list many glueless name servers each round. The trace remembers
// resolved names across rounds and caps how many names it resolves.
func TestDNSTraceBoundsNameServerLookups(t *testing.T) {
	var rounds atomic.Int32
	var nsLookups atomic.Int32
	var repeatedLookups atomic.Int32
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		if question.Qtype == dns.TypeA {
			nsLookups.Add(1)
			if question.Name == "ns.nuclei-test." {
				repeatedLookups.Add(1)
			}
			rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
			return
		}
		round := rounds.Add(1)
		cname, _ := dns.NewRR(fmt.Sprintf("%s 0 IN CNAME alias%d.nuclei-test.", question.Name, round))
		m.Answer = append(m.Answer, cname)
		ns, _ := dns.NewRR("ns.nuclei-test. 0 IN NS ns.nuclei-test.")
		m.Answer = append(m.Answer, ns)
		for i := range 12 {
			name := fmt.Sprintf("r%dn%d.", round, i)
			rr, _ := dns.NewRR(name + " 0 IN NS " + name)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	_, err = trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 4)
	require.NoError(t, err)
	require.Greater(t, rounds.Load(), int32(1), "the trace stopped before it reached the later rounds")
	require.EqualValues(t, 1, repeatedLookups.Load(), "the repeated name server was resolved again across rounds")
	require.LessOrEqual(t, nsLookups.Load(), int32(maxTraceNameServerLookups), "many name servers turned into unbounded resolver lookups")
}

// A name server lookup that times out on its own, before the scan context's
// deadline, is a failed name server rather than the end of the scan. The trace
// must cache it and keep going with its other name servers.
func TestDNSTraceContinuesWhenNameServerLookupTimesOutLocally(t *testing.T) {
	var goodLookups atomic.Int32
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading DoH request: %v", err)
			return
		}
		var q dns.Msg
		if err := q.Unpack(body); err != nil {
			t.Errorf("unpacking DoH request: %v", err)
			return
		}
		name := q.Question[0].Name
		if name == "broken.nuclei-test." {
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			return
		}
		goodLookups.Add(1)
		m := new(dns.Msg)
		m.SetReply(&q)
		rr, _ := dns.NewRR(name + " 0 IN A 127.0.0.1")
		m.Answer = append(m.Answer, rr)
		packed, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	t.Cleanup(doh.Close)

	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		broken, _ := dns.NewRR("trace.nuclei-test. 0 IN NS broken.nuclei-test.")
		good, _ := dns.NewRR("trace.nuclei-test. 0 IN NS good.nuclei-test.")
		m.Answer = append(m.Answer, broken, good)
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{root}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	client, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: []string{"doh:" + doh.URL},
		MaxRetries:    1,
		Timeout:       100 * time.Millisecond,
	})
	require.NoError(t, err)

	traceData, err := trace(context.Background(), t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 1)
	require.NoError(t, err, "a local lookup timeout ended a trace whose context was still live")
	require.Len(t, traceData.DNSData, 1)
	require.NotZero(t, goodLookups.Load(), "the trace did not try the other name server")
}

func TestDNSTraceHonorsContextCancellation(t *testing.T) {
	t.Run("query", func(t *testing.T) {
		server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {})
		previousRoots := retryabledns.RootDNSServersIPv4
		retryabledns.RootDNSServersIPv4 = []string{server}
		t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
		client, err := retryabledns.NewWithOptions(retryabledns.Options{
			BaseResolvers: []string{server},
			MaxRetries:    1,
			Timeout:       2 * time.Second,
		})
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := trace(ctx, t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 1)
			done <- err
		}()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.DeadlineExceeded)
		case <-time.After(time.Second):
			t.Fatal("trace did not return when the context ended during the root query")
		}
	})

	t.Run("resolve", func(t *testing.T) {
		server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			question := q.Question[0]
			if question.Qtype == dns.TypeA && question.Name == "ns.nuclei-test." {
				return
			}
			if question.Qtype == dns.TypeTXT {
				ns, _ := dns.NewRR("trace.nuclei-test. 0 IN NS ns.nuclei-test.")
				m.Ns = append(m.Ns, ns)
			}
			_ = w.WriteMsg(m)
		})
		previousRoots := retryabledns.RootDNSServersIPv4
		retryabledns.RootDNSServersIPv4 = []string{server}
		t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
		client, err := retryabledns.NewWithOptions(retryabledns.Options{
			BaseResolvers: []string{server},
			MaxRetries:    1,
			Timeout:       2 * time.Second,
		})
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := trace(ctx, t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 2)
			done <- err
		}()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.DeadlineExceeded)
		case <-time.After(time.Second):
			t.Fatal("trace did not return when the context ended during a name server lookup")
		}
	})
}

// A failed name server lookup is remembered across rounds, so a broken name
// server listed again does not repeat its full timeout every round.
func TestDNSTraceCachesFailedNameServerLookup(t *testing.T) {
	var rounds atomic.Int32
	var brokenLookups atomic.Int32
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		if question.Qtype == dns.TypeA {
			if question.Name == "broken.nuclei-test." {
				brokenLookups.Add(1)
				return
			}
			rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
			return
		}
		round := rounds.Add(1)
		cname, _ := dns.NewRR(fmt.Sprintf("%s 0 IN CNAME alias%d.nuclei-test.", question.Name, round))
		broken, _ := dns.NewRR("trace.nuclei-test. 0 IN NS broken.nuclei-test.")
		good, _ := dns.NewRR("trace.nuclei-test. 0 IN NS good.nuclei-test.")
		m.Answer = append(m.Answer, cname, broken, good)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: []string{server},
		MaxRetries:    1,
		Timeout:       200 * time.Millisecond,
	})
	require.NoError(t, err)

	_, err = trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 3)
	require.NoError(t, err)
	// Every round answers with a new CNAME, so the repeated-server break does not
	// fire and the trace runs all three rounds it was given. That is what makes
	// this a cross-round check: the broken name server is listed in each round,
	// and the assertion below is that its lookup happened once.
	require.EqualValues(t, 3, rounds.Load())
	require.EqualValues(t, 1, brokenLookups.Load(), "the failed name server was looked up again in a later round")
}

// TestDNSTraceQueriesTheClassOfTheRequest guards the class of the trace
// queries: a trace used to ask every name server for class IN whatever the
// request asked for, because retryabledns' per-server query builds its question
// with SetQuestion. A CH request whose trace asks IN describes the delegation of
// the right name with the wrong class.
func TestDNSTraceQueriesTheClassOfTheRequest(t *testing.T) {
	var mu sync.Mutex
	var classes []uint16
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		classes = append(classes, q.Question[0].Qclass)
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(q)
		rr, err := dns.NewRR(q.Question[0].Name + ` 0 CH TXT "answer"`)
		require.NoError(t, err)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	traceData, err := trace(context.Background(), t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassCHAOS, 1)
	require.NoError(t, err)
	require.NotEmpty(t, traceData.DNSData)

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, classes, "the trace sent no query")
	for _, class := range classes {
		require.Equal(t, uint16(dns.ClassCHAOS), class, "a trace query asked a class other than the one the request asked for")
	}
}

// TestDNSRequestTracesWithTheClassItAsks guards the plumbing between the
// template and the trace end to end: a request that asks class CHAOS executes
// against a server, and every query that reaches the server, the request's own
// and each of its trace queries, carries CHAOS. Asserting the compiled field
// alone would pass even if the request handed the trace class IN.
func TestDNSRequestTracesWithTheClassItAsks(t *testing.T) {
	var mu sync.Mutex
	var classes []uint16
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		classes = append(classes, q.Question[0].Qclass)
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(q)
		rr, err := dns.NewRR(q.Question[0].Name + ` 0 CH TXT "answer"`)
		if err != nil {
			return
		}
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	request := traceRequest(t, "dns-trace-class", []string{server})
	request.Class = "CHAOS"
	require.NoError(t, request.Compile(request.options))
	require.Equal(t, uint16(dns.ClassCHAOS), request.class)

	// the network policy judges each name server by the execution state of the
	// scan, so the request runs under an initialized one
	executionID := request.options.Options.ExecutionId
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	mu.Lock()
	defer mu.Unlock()
	// the request's own query and at least one of its trace, so the assertions
	// below exercise the trace rather than the request alone
	require.GreaterOrEqual(t, len(classes), 2, "the trace sent no query after the request's own query")
	for _, class := range classes {
		require.Equal(t, uint16(dns.ClassCHAOS), class, "a query of the request or of its trace asked a class other than CHAOS")
	}
}

// TestDNSTraceKeepsAnErrorResponse guards the reply a server refuses with: a
// response code that is not a success comes back from retryabledns together with
// an error, and it is still the server's reply. Dropping it would hide the
// response code and the authority section of a delegation that answered the
// question with NXDOMAIN or REFUSED.
func TestDNSTraceKeepsAnErrorResponse(t *testing.T) {
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		rr, err := dns.NewRR(q.Question[0].Name + ` 0 IN SOA ns.nuclei-test. hostmaster.nuclei-test. 1 2 3 4 5`)
		require.NoError(t, err)
		m.Ns = append(m.Ns, rr)
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	traceData, err := trace(context.Background(), t.Name(), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 1)
	require.NoError(t, err)
	require.Len(t, traceData.DNSData, 1, "the trace dropped the reply of a server that answered with an error code")
	require.Equal(t, "NXDOMAIN", traceData.DNSData[0].StatusCode)
	require.NotNil(t, traceData.DNSData[0].RawResp)
}

// TestDNSTraceDropsAReplyThatDoesNotUnpack guards the error of the exchange: a
// datagram that fails to unpack comes back as a partial message, whose response
// code and name servers look valid, and the trace must not record it.
func TestDNSTraceDropsAReplyThatDoesNotUnpack(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = packetConn.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, addr, readErr := packetConn.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			var question dns.Msg
			if unpackErr := question.Unpack(buffer[:n]); unpackErr != nil {
				continue
			}
			reply := new(dns.Msg)
			reply.SetReply(&question)
			ns, rrErr := dns.NewRR("followed.nuclei-test. 0 IN NS ns.nuclei-test.")
			if rrErr == nil {
				reply.Answer = append(reply.Answer, ns)
			}
			packed, packErr := reply.Pack()
			if packErr != nil {
				continue
			}
			// one additional record is announced and then cut short
			packed[10], packed[11] = 0, 1
			packed = append(packed, 0xc0, 0x0c, 0x00, 0x02)
			_, _ = packetConn.WriteTo(packed, addr)
		}
	}()
	server := packetConn.LocalAddr().String()
	_, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })
	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	traceData, err := trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 2)
	require.NoError(t, err)
	require.Empty(t, traceData.DNSData, "a reply that did not unpack was recorded as the answer of the server")
}
