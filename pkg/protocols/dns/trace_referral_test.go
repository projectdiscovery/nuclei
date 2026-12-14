package dns

import (
	"context"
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
	"github.com/projectdiscovery/retryabledns"
)

// A root server does not answer for the name it is asked about: it returns a
// referral that lists the name servers of the next zone in the authority
// section, with their addresses in the additional section. retryabledns parses
// only the answer section, so the trace has to read the referral itself or it
// stops at the root servers.
func TestDNSTraceFollowsReferralInAuthoritySection(t *testing.T) {
	var authoritativeHits atomic.Int32
	authoritative := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		authoritativeHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "authoritative"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(authoritative)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	// root stands in for the root servers and for the scan resolvers.
	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == "ns.nuclei-test." && question.Qtype == dns.TypeA:
			rr, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "trace.nuclei-test.":
			// the referral, exactly as a root server returns it
			ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Ns = append(m.Ns, ns)
			glue, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Extra = append(m.Extra, glue)
		default:
			rr, _ := dns.NewRR(question.Name + ` 0 IN TXT "public"`)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{root}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InternalResolversList = []string{root}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-referral",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "{{FQDN}}",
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
	require.Contains(t, event["trace"], "nuclei-test", "trace did not query the root servers")
	require.NotZero(t, authoritativeHits.Load(), "trace did not follow the referral of the root server")
}

// A response that answers the question ends the trace. An authoritative server
// that also lists its zone's name servers in the authority section used to count
// as a referral, so the trace asked the second name server of the same zone for a
// name it already had.
func TestDNSTraceStopsAtAnAnswerThatListsItsZone(t *testing.T) {
	var authoritativeHits, secondHits atomic.Int32
	authoritative := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		authoritativeHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "authoritative"`)
		m.Answer = append(m.Answer, rr)
		// the zone's own delegation, which is not a referral for this name
		ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns2.nuclei-test.")
		m.Ns = append(m.Ns, ns)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(authoritative)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	// The second name server of the zone, on an address the trace has not asked,
	// so a referral to it would really be followed.
	second := serveTraceDNS(t, "127.0.0.2:"+port, func(w dns.ResponseWriter, q *dns.Msg) {
		secondHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "second"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	require.Contains(t, second, "127.0.0.2")

	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Qtype == dns.TypeA && question.Name == "ns2.nuclei-test.":
			rr, _ := dns.NewRR("ns2.nuclei-test. 0 IN A 127.0.0.2")
			m.Answer = append(m.Answer, rr)
		case question.Qtype == dns.TypeA:
			rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "trace.nuclei-test.":
			ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Ns = append(m.Ns, ns)
			glue, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Extra = append(m.Extra, glue)
		default:
			rr, _ := dns.NewRR(question.Name + ` 0 IN TXT "public"`)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{root}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InternalResolversList = []string{root}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-answer",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "{{FQDN}}",
		Retries:           1,
		Trace:             true,
		TraceMaxRecursion: 5,
	}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, authoritativeHits.Load(), "the trace did not reach the authoritative server")
	require.Zero(t, secondHits.Load(), "the trace followed the answer's own delegation to another server of the zone")
}

// A referral carries the addresses of its name servers in the additional
// section. The trace uses them instead of resolving every name server through
// the scan resolvers, which for a root referral of a common TLD is thirteen
// lookups for the one address the hop uses.
func TestDNSTraceUsesReferralGlue(t *testing.T) {
	var authoritativeHits, resolvedHits atomic.Int32
	authoritative := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		authoritativeHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "authoritative"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(authoritative)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	// The address the scan resolvers would give for the name server, so a trace
	// that resolves the name instead of reading the glue ends up here.
	resolved := serveTraceDNS(t, "127.0.0.2:"+port, func(w dns.ResponseWriter, q *dns.Msg) {
		resolvedHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "resolved"`)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	require.Contains(t, resolved, "127.0.0.2")

	resolver := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if rr, err := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.2"); err == nil {
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})

	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Qtype == dns.TypeA:
			rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "trace.nuclei-test.":
			ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Ns = append(m.Ns, ns)
			glue, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Extra = append(m.Extra, glue)
		default:
			rr, _ := dns.NewRR(question.Name + ` 0 IN TXT "public"`)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{root}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InternalResolversList = []string{resolver}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-glue",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "{{FQDN}}",
		Retries:           1,
		Trace:             true,
		TraceMaxRecursion: 5,
	}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, authoritativeHits.Load(), "the trace did not use the glue address of the referral")
	require.Zero(t, resolvedHits.Load(), "the trace resolved the name server instead of using the glue")
}
