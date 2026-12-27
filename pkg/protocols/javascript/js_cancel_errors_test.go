package javascript_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

func runErrorMatcherScript(t *testing.T, code, errorKind string, cancelAfter time.Duration) (int, *countingProgress, error) {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "js-error-cancel"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	progress := &countingProgress{}
	executorOptions.Progress = progress

	request := &javascript.Request{
		Args: map[string]interface{}{},
		Code: code,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
			Errors: []string{errorKind},
		}}},
	}
	require.NoError(t, request.Compile(executorOptions))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if cancelAfter > 0 {
		time.AfterFunc(cancelAfter, cancel)
	}

	var matched int
	err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, "127.0.0.1:1"), nil, nil,
		func(e *output.InternalWrappedEvent) {
			if e != nil && e.OperatorsResult != nil && e.OperatorsResult.Matched {
				matched++
			}
		})
	return matched, progress, err
}

// A script still running when its scan is cancelled is not a request error: an
// error matcher must not report it, and the request still counts as processed.
func TestErrorMatcherIgnoresCancelledScript(t *testing.T) {
	for _, errorKind := range []string{"any", "connection"} {
		t.Run(errorKind, func(t *testing.T) {
			matched, progress, err := runErrorMatcherScript(t, `while (true) {}`, errorKind, 300*time.Millisecond)

			require.Error(t, err)
			require.ErrorIs(t, err, context.Canceled)
			require.Zero(t, matched, "a cancelled script is not a request error")
			require.EqualValues(t, 1, progress.requests.Load())
		})
	}
}

// A script that fails on its own still reaches the error matcher.
func TestErrorMatcherStillMatchesScriptError(t *testing.T) {
	matched, _, _ := runErrorMatcherScript(t, `throw new Error("boom")`, "any", 0)

	require.Equal(t, 1, matched)
}
