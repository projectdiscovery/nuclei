package templates

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// A cluster names itself on the request it runs, not on the engine's options.
// Those options are shared with the other clusters and with the templates that
// are not clustered, so an id written there would leave the id of the last
// cluster clustered for all of them, and the caller's options would come back
// renamed.
//
//nolint:paralleltest // testutils.Init state is shared
func TestClusterTemplatesKeepsEachClusterOwnID(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	engineOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "engine-template",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "engine"},
	})
	t.Cleanup(engineOptions.RateLimiter.Stop)

	// every template of a scan is compiled with its own options, as the loader
	// hands each parsed template its own copy
	member := func(id, path string) *Template {
		options := engineOptions.Copy()
		request := &httpprotocol.Request{Path: []string{path}}
		request.Method = httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet}
		require.NoError(t, request.Compile(options))

		template := &Template{ID: id, Path: id + ".yaml", RequestsHTTP: []*httpprotocol.Request{request}}
		template.Options = options
		return template
	}

	// two clusters: one per path
	members := []*Template{
		member("first-a", "{{BaseURL}}/first"),
		member("first-b", "{{BaseURL}}/first"),
		member("second-a", "{{BaseURL}}/second"),
		member("second-b", "{{BaseURL}}/second"),
	}

	final, clustered, _ := ClusterTemplates(members, engineOptions)
	require.Equal(t, 4, clustered, "every member is clustered")
	require.Len(t, final, 2, "one template per cluster")

	ids := make(map[string]struct{}, len(final))
	for _, template := range final {
		cluster, ok := template.Executer.(*ClusterExecuter)
		require.True(t, ok, "the template of a cluster runs the cluster executer")
		request, ok := cluster.requests.(*httpprotocol.Request)
		require.True(t, ok, "a cluster of http templates runs an http request")
		require.Equal(t, template.ID, request.Options().TemplateID,
			"a cluster names itself on the request it runs")
		ids[request.Options().TemplateID] = struct{}{}
	}
	require.Len(t, ids, 2, "each cluster carries its own id")

	require.Equal(t, "engine-template", engineOptions.TemplateID,
		"clustering leaves the caller's options as they were")
}

// scriptedRequest is a request whose execution is written by the test: it
// reports the events it is given, on the goroutines it chooses, and matches
// whatever it is asked about.
type scriptedRequest struct {
	events []*output.InternalWrappedEvent
	// concurrent reports every event from its own goroutine at once.
	concurrent bool
}

func (r *scriptedRequest) Compile(*protocols.ExecutorOptions) error { return nil }
func (r *scriptedRequest) Requests() int                            { return len(r.events) }
func (r *scriptedRequest) GetID() string                            { return "" }
func (r *scriptedRequest) Type() templateTypes.ProtocolType         { return templateTypes.HTTPProtocol }
func (r *scriptedRequest) GetCompiledOperators() []*operators.Operators {
	return nil
}
func (r *scriptedRequest) Match(map[string]interface{}, *matchers.Matcher) (bool, []string) {
	return true, nil
}
func (r *scriptedRequest) Extract(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
	return nil
}
func (r *scriptedRequest) MakeResultEventItem(*output.InternalWrappedEvent) *output.ResultEvent {
	return nil
}
func (r *scriptedRequest) MakeResultEvent(*output.InternalWrappedEvent) []*output.ResultEvent {
	return nil
}
func (r *scriptedRequest) ExecuteWithResults(_ *contextargs.Context, _, _ output.InternalEvent, callback protocols.OutputEventCallback) error {
	if !r.concurrent {
		for _, event := range r.events {
			callback(event)
		}
		return nil
	}

	var wg sync.WaitGroup
	for _, event := range r.events {
		wg.Go(func() { callback(event) })
	}
	wg.Wait()
	return nil
}

func matchingClusterExecuter(t *testing.T, request protocols.Request) (*ClusterExecuter, *scan.ScanContext) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "cluster-test",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster-test"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	operator := &operators.Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"hello"},
			Part:  "body",
		}},
	}

	executer := &ClusterExecuter{
		requests: request,
		operators: []*clusteredOperator{{
			templateID:   "cluster-test",
			templatePath: "cluster-test.yaml",
			operator:     operator,
		}},
		templateType: templateTypes.HTTPProtocol,
		options:      executerOpts,
	}

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))
	return executer, ctx
}

func matchEvent() *output.InternalWrappedEvent {
	return &output.InternalWrappedEvent{
		InternalEvent: map[string]interface{}{"body": "hello world"},
	}
}

// A request reports each response as it reads it, and an out-of-band response
// is reported by the interactsh poller, so a cluster can record a match on
// more than one goroutine at once.
func TestClusterExecuteRecordsConcurrentMatches(t *testing.T) {
	request := &scriptedRequest{events: []*output.InternalWrappedEvent{matchEvent(), matchEvent()}, concurrent: true}
	executer, ctx := matchingClusterExecuter(t, request)

	matched, err := executer.Execute(ctx)
	require.NoError(t, err)
	require.True(t, matched, "a cluster reports the match one of its members made")
}

// Execute ignores an empty event, so the path that logs results must too.
func TestClusterExecuteWithResultsIgnoresEmptyEvent(t *testing.T) {
	request := &scriptedRequest{events: []*output.InternalWrappedEvent{nil}}
	executer, ctx := matchingClusterExecuter(t, request)

	results, err := executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	require.Empty(t, results)
}

// An event without an internal map is reported by a failed request that used
// interactsh. A member whose matcher matches the empty event must not panic.
func TestClusterExecuteWithResultsKeepsEventWithoutInternalEvent(t *testing.T) {
	request := &scriptedRequest{events: []*output.InternalWrappedEvent{{}}}
	executer, ctx := matchingClusterExecuter(t, request)

	matcher := &matchers.Matcher{
		Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
		DSL:  []string{"true"},
	}
	executer.operators[0].operator = &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, executer.operators[0].operator.Compile())

	require.NotPanics(t, func() {
		_, err := executer.ExecuteWithResults(ctx)
		require.NoError(t, err)
	})
}
