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
// that also lists its zone's name servers in the authority section would
// otherwise count as a referral, and the trace would ask another server of the
// same zone for a name it already has.
//
// Every fixture in these tests binds 127.0.0.1 on its own port: a stock macOS
// host configures no other loopback address.
func TestDNSTraceStopsAtAnAnswerThatListsItsZone(t *testing.T) {
	var authoritativeHits, resolvedHits atomic.Int32
	authoritative := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		authoritativeHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "authoritative"`)
		m.Answer = append(m.Answer, rr)
		// the zone's own delegation, which is not a referral for this name
		ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns.nuclei-test.")
		m.Ns = append(m.Ns, ns)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(authoritative)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	// A trace that reads the answer as a referral resolves the name server it
	// lists, so a resolver lookup is what tells the two behaviours apart.
	resolver := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Name == "ns.nuclei-test." {
			resolvedHits.Add(1)
			if rr, err := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1"); err == nil {
				m.Answer = append(m.Answer, rr)
			}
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
	require.Zero(t, resolvedHits.Load(), "the trace followed the delegation an answer listed")
}

// A referral carries the addresses of its name servers in the additional
// section. The trace uses them instead of resolving every name server through
// the scan resolvers, which for a root referral of a common TLD is thirteen
// lookups for the one address the hop uses. The names are compared without
// regard to case, as DNS names are.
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

	// What the scan resolvers answer for the name server: a trace that resolves
	// the name instead of reading the glue asks this and counts here.
	resolver := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Name == "ns.nuclei-test." {
			resolvedHits.Add(1)
			if rr, err := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1"); err == nil {
				m.Answer = append(m.Answer, rr)
			}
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
			// the owner name of the glue record is written in another case, as a
			// zone may write it
			glue, _ := dns.NewRR("NS.Nuclei-Test. 0 IN A 127.0.0.1")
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

// A negative answer carries the SOA of the zone that answered, together with
// that zone's name servers, and delegates nothing: a TXT query for a name with
// no TXT record still ends at the server that answered.
func TestDNSTraceStopsAtANegativeAnswer(t *testing.T) {
	var authoritativeHits, resolvedHits atomic.Int32
	authoritative := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		authoritativeHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(q.Question[0].Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
			return
		}
		// NODATA: no answer, the zone's SOA and another of its name servers in
		// authority
		soa, _ := dns.NewRR("nuclei-test. 0 IN SOA ns.nuclei-test. hostmaster.nuclei-test. 1 7200 3600 1209600 3600")
		m.Ns = append(m.Ns, soa)
		ns, _ := dns.NewRR("nuclei-test. 0 IN NS ns2.nuclei-test.")
		m.Ns = append(m.Ns, ns)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(authoritative)
	require.NoError(t, err)
	previousPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = previousPort })

	resolver := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Name == "ns2.nuclei-test." {
			resolvedHits.Add(1)
			if rr, err := dns.NewRR("ns2.nuclei-test. 0 IN A 127.0.0.1"); err == nil {
				m.Answer = append(m.Answer, rr)
			}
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
		ID:   "dns-trace-negative-answer",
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
	require.Zero(t, resolvedHits.Load(), "the trace followed the name servers of a negative answer")
}
