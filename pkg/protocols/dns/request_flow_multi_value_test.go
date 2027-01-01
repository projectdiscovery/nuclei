package dns

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

type storeDebugWriter struct {
	*testutils.MockOutputWriter
	last string
}

func (w *storeDebugWriter) WriteStoreDebugData(host, templateID, eventType string, data string) {
	w.last = data
}

// A flow request queries the first value of a multi-value extract instead of
// the whole list kept in the template context.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowDNSRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.StoreResponse = true
	options.PerHostRateLimit = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "dns-flow-multi-value"})
	executerOpts.Flow = "dns();"
	store := &storeDebugWriter{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)}
	executerOpts.Output = store

	recursion := false
	request := &Request{
		ID:          "dns-flow-multi-value",
		RequestType: DNSRequestTypeHolder{DNSRequestType: A},
		Class:       "INET",
		Retries:     1,
		Recursion:   &recursion,
		Name:        "{{token}}",
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	// Stopping the dialers after compile keeps the request from sending a
	// packet. The rate limiter rejects it after the request is rendered.
	protocolstate.Close(options.ExecutionId)
	err := request.ExecuteWithResults(target, output.InternalEvent{"token": "alpha"}, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, "could not take rate limit")
	require.Contains(t, store.last, ";alpha.")
	require.NotContains(t, store.last, "beta")
}

func TestFlowDNSRequestEvaluatesTemplateVariables(t *testing.T) {
	modes := []struct {
		name  string
		multi bool
		flow  string
	}{
		{name: "flow", flow: "dns();"},
		{name: "multiproto", multi: true},
	}
	tests := []struct {
		name      string
		value     string
		extracted string
		wantName  string
	}{
		{name: "request value", value: "{{FQDN}}", wantName: "example.com"},
		{name: "extracted value", value: "{{extracted}}", extracted: "alpha", wantName: "alpha"},
	}
	for _, mode := range modes {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				options := testutils.DefaultOptions.Copy()
				options.SetExecutionID(t.Name())
				options.StoreResponse = true
				options.PerHostRateLimit = true
				testutils.Init(options)
				t.Cleanup(func() { testutils.Cleanup(options) })

				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "dns-flow-template-vars"})
				executerOpts.IsMultiProtocol = mode.multi
				executerOpts.Flow = mode.flow
				templateVars := variables.Variable{
					LazyEval:                  true,
					InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
				}
				templateVars.Set("addr", tt.value)
				executerOpts.Variables = templateVars
				store := &storeDebugWriter{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)}
				executerOpts.Output = store

				recursion := false
				request := &Request{
					ID:          "dns-flow-template-vars",
					RequestType: DNSRequestTypeHolder{DNSRequestType: A},
					Class:       "INET",
					Retries:     1,
					Recursion:   &recursion,
					Name:        "{{addr}}",
				}
				require.NoError(t, request.Compile(executerOpts))

				target := contextargs.NewWithInput(context.Background(), "example.com")
				ctx := executerOpts.GetTemplateCtx(target.MetaInput)
				if tt.extracted != "" {
					ctx.Set("extracted", tt.extracted)
				}
				stale := map[string]interface{}{"addr": tt.value}
				ctx.Merge(stale)
				ctx.MergeTemplateVariables(stale)
				metadata := output.InternalEvent(ctx.GetAll())

				protocolstate.Close(options.ExecutionId)
				err := request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
				require.ErrorContains(t, err, "could not take rate limit")
				require.Contains(t, store.last, ";"+tt.wantName+".")
			})
		}
	}
}

func TestDNSOutputEventKeepsEvaluatedTemplateVariableWithTemplateCtx(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{
		PacketConn: conn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			for _, q := range r.Question {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.34"),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown() })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "dns-event-template-vars"})
	executerOpts.IsMultiProtocol = true
	templateVars := variables.Variable{
		LazyEval:                  true,
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	templateVars.Set("expected", "{{FQDN}}")
	executerOpts.Variables = templateVars

	recursion := false
	request := &Request{
		ID:          "dns-event-template-vars",
		RequestType: DNSRequestTypeHolder{DNSRequestType: A},
		Class:       "INET",
		Retries:     1,
		Recursion:   &recursion,
		Name:        "{{expected}}",
		Resolvers:   []string{conn.LocalAddr().String()},
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com")
	ctx := executerOpts.GetTemplateCtx(target.MetaInput)
	stale := map[string]interface{}{"expected": "{{FQDN}}"}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)

	var gotEvent output.InternalEvent
	err = request.ExecuteWithResults(target, output.InternalEvent(ctx.GetAll()), nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.NoError(t, err)
	require.Equal(t, "example.com.", gotEvent["expected"], "matcher event must keep evaluated template variable")
}
