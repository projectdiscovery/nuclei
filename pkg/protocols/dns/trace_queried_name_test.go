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

// A template can query a name other than the input it runs on. The trace has
// to follow the name the request asks for, the same name its response and its
// question field describe, not the input host.
func TestDNSTraceFollowsTheQueriedName(t *testing.T) {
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

	// root delegates the queried name and knows nothing about the input name.
	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == "ns.nuclei-test." && question.Qtype == dns.TypeA:
			rr, _ := dns.NewRR("ns.nuclei-test. 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		case question.Name == "_dmarc.nuclei-test.":
			rr, _ := dns.NewRR("_dmarc.nuclei-test. 0 IN NS ns.nuclei-test.")
			m.Answer = append(m.Answer, rr)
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
		ID:   "dns-trace-queried-name",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "_dmarc.nuclei-test",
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
	require.Contains(t, event["question"], "_dmarc.nuclei-test", "the request did not query the name of the template")
	require.Contains(t, event["trace"], "_dmarc.nuclei-test", "the trace followed the input host instead of the queried name")
	require.NotZero(t, authoritativeHits.Load(), "the trace did not follow the delegation of the queried name")
}
