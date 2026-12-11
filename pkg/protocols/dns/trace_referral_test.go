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
