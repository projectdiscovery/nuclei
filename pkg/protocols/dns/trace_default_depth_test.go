package dns

import (
	"context"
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

// A template that turns on trace without setting trace-max-recursion still
// traces: the request defaults the depth the same way it defaults retries and
// recursion, instead of running a trace that queries nothing.
func TestDNSTraceDefaultsRecursionDepth(t *testing.T) {
	root := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + ` 0 IN TXT "public"`)
		m.Answer = append(m.Answer, rr)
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
		ID:   "dns-trace-default-depth",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType: DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:       "INET",
		Name:        "{{FQDN}}",
		Retries:     1,
		Trace:       true,
	}
	require.NoError(t, request.Compile(executerOpts))
	require.Equal(t, 100, request.TraceMaxRecursion, "trace-max-recursion default is not 100")

	var event output.InternalEvent
	input := contextargs.NewWithInput(context.Background(), "trace.nuclei-test")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(e *output.InternalWrappedEvent) {
		event = e.InternalEvent
	}))
	require.NotEmpty(t, event["trace"], "the trace ran no queries")
}

func TestDNSTraceDefaultsNegativeRecursionDepth(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-negative-depth",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	request := &Request{
		RequestType:       DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:             "INET",
		Name:              "{{FQDN}}",
		Retries:           1,
		Trace:             true,
		TraceMaxRecursion: -1,
	}
	require.NoError(t, request.Compile(executerOpts))
	require.Equal(t, 100, request.TraceMaxRecursion, "negative trace-max-recursion is not treated as unset")
}

func TestDNSTraceKeepsPositiveRecursionDepth(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-trace-positive-depth",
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
	require.Equal(t, 5, request.TraceMaxRecursion, "positive trace-max-recursion was overwritten")

	untraced := &Request{
		RequestType: DNSRequestTypeHolder{DNSRequestType: TXT},
		Class:       "INET",
		Name:        "{{FQDN}}",
		Retries:     1,
	}
	require.NoError(t, untraced.Compile(executerOpts))
	require.Zero(t, untraced.TraceMaxRecursion, "the depth changed when tracing is off")
}
