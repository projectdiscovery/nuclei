package templates //nolint:testpackage // it builds the unexported ClusterExecuter

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpproto "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// resultRequest reports one event and builds the result for it, so the cluster's
// write path is reached without a live request.
type resultRequest struct {
	protocols.Request

	event *output.InternalWrappedEvent
}

// a zero-value http request answers Match for an event of its type, which is what
// the clustered operator asks before it matches
func newResultRequest(event *output.InternalWrappedEvent) resultRequest {
	return resultRequest{Request: &httpproto.Request{}, event: event}
}

func (r resultRequest) ExecuteWithResults(
	_ *contextargs.Context, _, _ output.InternalEvent, callback protocols.OutputEventCallback,
) error {
	callback(r.event)
	return nil
}

func (r resultRequest) MakeResultEvent(*output.InternalWrappedEvent) []*output.ResultEvent {
	return []*output.ResultEvent{{TemplateID: "cluster-test", Matched: "https://example.com", Host: "example.com"}}
}

// TestClusterReportsAnUnpersistedResult guards the clustered path: a sink that
// refuses a member's result used to be discarded, so both core strategies took
// the result as persisted, removed the target from InFlight and could mark the
// scan complete, and a resumed scan skipped the finding.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestClusterReportsAnUnpersistedResult(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "cluster-test",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster-test"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	writer, ok := executerOpts.Output.(*testutils.MockOutputWriter)
	require.True(t, ok)
	writer.WriteErr = errors.New("no space left on device")

	cluster := &ClusterExecuter{
		requests: newResultRequest(&output.InternalWrappedEvent{
			InternalEvent: map[string]interface{}{"body": "hello world"},
		}),
		operators: []*clusteredOperator{{
			templateID:   "cluster-test",
			templatePath: "cluster-test.yaml",
			operator: &operators.Operators{Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"hello"},
				Part:  "body",
			}}},
		}},
		templateType: templateTypes.HTTPProtocol,
		options:      executerOpts,
	}
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))

	matched, err := cluster.Execute(ctx)
	require.True(t, matched, "a cluster reports the match one of its members made")
	require.True(t, output.IsResultNotPersisted(err), "the refused result was not reported to the caller")
}

// failingResultRequest reports one event and then fails, as a request that
// matched before a later step errored does.
type failingResultRequest struct {
	resultRequest

	err error
}

func (r failingResultRequest) ExecuteWithResults(
	input *contextargs.Context, dynamic, previous output.InternalEvent, callback protocols.OutputEventCallback,
) error {
	_ = r.resultRequest.ExecuteWithResults(input, dynamic, previous, callback)
	return r.err
}

// A refused result next to a request error is still reported: the request
// error alone would let core count the target as done.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestClusterReportsAnUnpersistedResultNextToARequestError(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "cluster-test",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster-test"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	writer, ok := executerOpts.Output.(*testutils.MockOutputWriter)
	require.True(t, ok)
	writer.WriteErr = errors.New("no space left on device")

	requestErr := errors.New("connection reset")
	cluster := &ClusterExecuter{
		requests: failingResultRequest{
			resultRequest: newResultRequest(&output.InternalWrappedEvent{
				InternalEvent: map[string]interface{}{"body": "hello world"},
			}),
			err: requestErr,
		},
		operators: []*clusteredOperator{{
			templateID:   "cluster-test",
			templatePath: "cluster-test.yaml",
			operator: &operators.Operators{Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"hello"},
				Part:  "body",
			}}},
		}},
		templateType: templateTypes.HTTPProtocol,
		options:      executerOpts,
	}
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))

	_, err := cluster.Execute(ctx)
	require.ErrorIs(t, err, requestErr, "the request error is kept")
	require.True(t, output.IsResultNotPersisted(err), "the refused result was dropped next to the request error")
}
