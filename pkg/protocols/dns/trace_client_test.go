package dns

import (
	"context"
	"net"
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
	"github.com/projectdiscovery/retryabledns"
)

func traceRequest(t *testing.T, id string, resolvers []string) *Request {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   id,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "{{FQDN}}",
		Retries:           2,
		Trace:             true,
		TraceMaxRecursion: 5,
		Resolvers:         resolvers,
	}
	require.NoError(t, request.Compile(executerOpts))
	return request
}

// A trace looks up the name servers through the resolvers of the request. With
// a resolver given as a template variable, the request builds its own client at
// run time, and the trace has to use that client, not the default resolvers.
func TestDNSTraceUsesPerRequestResolverClient(t *testing.T) {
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

	request := traceRequest(t, "dns-trace-var-resolver", []string{"{{scan_resolver}}"})

	var event output.InternalEvent
	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, output.InternalEvent{"scan_resolver": public}, nil, func(e *output.InternalWrappedEvent) {
			event = e.InternalEvent
		})
	}()
	select {
	case err = <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("request did not finish")
	}
	require.NoError(t, err)
	require.NotNil(t, event)
	require.NotZero(t, internalHits.Load(), "trace did not look up the name servers through the resolver of the request")
}

func TestDNSTraceCancellationDoesNotEmitEvent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	var traceStarted atomic.Bool
	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		traceStarted.Store(true)
		cancel()
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	previousRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{root}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = previousRoots })

	request := traceRequest(t, "dns-trace-cancel", []string{resolver})
	input := contextargs.NewWithInput(ctx, "trace.nuclei-test")
	var events int
	err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) { events++ })
	require.True(t, traceStarted.Load(), "the lookup must succeed and the trace must start")
	require.Zero(t, events, "a cancelled trace must not emit an event")
	require.ErrorIs(t, err, context.Canceled)
}
