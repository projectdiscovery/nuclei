package fuzz

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type unresolvedProgress struct {
	progress.Progress
	skipped atomic.Int64
}

func (p *unresolvedProgress) IncrementSkippedUnresolved(count int64) { p.skipped.Add(count) }
func (p *unresolvedProgress) SkippedUnresolved() uint64              { return uint64(p.skipped.Load()) }

func newBaseRequest(t *testing.T) *retryablehttp.Request {
	t.Helper()
	req, err := retryablehttp.NewRequest("GET", "http://127.0.0.1/?a=1", nil)
	require.NoError(t, err)
	return req
}

func newUnresolvedExecutorOptions(prog *unresolvedProgress) *protocols.ExecutorOptions {
	return &protocols.ExecutorOptions{
		TemplateID: "unresolved-fuzz",
		Variables:  variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(0)},
		Constants:  map[string]interface{}{},
		Options:    &types.Options{},
		Progress:   prog,
	}
}

func TestUnresolvedRuleVariablesAreSkipped(t *testing.T) {
	tests := map[string]*Rule{
		"keys":          {Part: "query", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"keys-regex":    {Part: "query", KeysRegex: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"values-regex":  {Part: "query", ValuesRegex: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"replace-regex": {Part: "query", Type: "replace-regex", ReplaceRegex: `{{to_lower("{{nosuchkey}}")}}`},
	}
	for name, rule := range tests {
		t.Run(name, func(t *testing.T) {
			prog := &unresolvedProgress{}
			executorOpts := &protocols.ExecutorOptions{
				TemplateID: "unresolved-fuzz",
				Variables:  variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(0)},
				Constants:  map[string]interface{}{},
				Options:    &types.Options{},
				Progress:   prog,
			}
			// the template still loads
			require.NoError(t, rule.Compile(nil, executorOpts))

			input := &ExecuteRuleInput{Input: contextargs.NewWithInput(context.Background(), "http://127.0.0.1/?a=1"), BaseRequest: newBaseRequest(t)}
			require.NoError(t, rule.Execute(input))
			require.NoError(t, rule.Execute(input))
			require.Equal(t, uint64(2), prog.SkippedUnresolved())
		})
	}
}

func TestRecompiledRuleClearsUnresolvedError(t *testing.T) {
	rule := &Rule{Part: "query", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}}
	prog := &unresolvedProgress{}
	executorOpts := &protocols.ExecutorOptions{
		TemplateID: "unresolved-fuzz",
		Variables:  variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(0)},
		Constants:  map[string]interface{}{},
		Options:    &types.Options{},
		Progress:   prog,
	}
	require.NoError(t, rule.Compile(nil, executorOpts))
	require.Error(t, rule.unresolvedErr)

	// the same rule now compiles with values that resolve
	rule.Keys = []string{"a"}
	require.NoError(t, rule.Compile(nil, executorOpts))
	require.NoError(t, rule.unresolvedErr)

	input := &ExecuteRuleInput{Input: contextargs.NewWithInput(context.Background(), "http://127.0.0.1/?a=1"), BaseRequest: newBaseRequest(t)}
	_ = rule.Execute(input)
	require.Zero(t, prog.SkippedUnresolved())
}

func TestUnresolvedRuleNotApplicableIsNotCounted(t *testing.T) {
	rule := &Rule{Part: "query", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}}
	prog := &unresolvedProgress{}
	require.NoError(t, rule.Compile(nil, newUnresolvedExecutorOptions(prog)))

	input := &ExecuteRuleInput{Input: contextargs.NewWithInput(context.Background(), "http://127.0.0.1/?a=1")}
	err := rule.Execute(input)
	require.Error(t, err)
	require.True(t, IsErrRuleNotApplicable(err))
	require.Zero(t, prog.SkippedUnresolved())
}

func TestUnresolvedRuleStillValidatesOtherFields(t *testing.T) {
	t.Run("missing replace-regex", func(t *testing.T) {
		rule := &Rule{Part: "query", Type: "replace-regex", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}}
		require.ErrorContains(t, rule.Compile(nil, newUnresolvedExecutorOptions(&unresolvedProgress{})), "replace-regex is required")
	})
	t.Run("invalid keys-regex", func(t *testing.T) {
		rule := &Rule{Part: "query", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}, KeysRegex: []string{"("}}
		require.ErrorContains(t, rule.Compile(nil, newUnresolvedExecutorOptions(&unresolvedProgress{})), "could not compile key regex")
	})
}

func TestUnresolvedRuleVariablesFailValidation(t *testing.T) {
	tests := map[string]*Rule{
		"keys":          {Part: "query", Keys: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"keys-regex":    {Part: "query", KeysRegex: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"values-regex":  {Part: "query", ValuesRegex: []string{`{{to_lower("{{nosuchkey}}")}}`}},
		"replace-regex": {Part: "query", Type: "replace-regex", ReplaceRegex: `{{to_lower("{{nosuchkey}}")}}`},
	}
	for name, rule := range tests {
		t.Run(name, func(t *testing.T) {
			executorOpts := newUnresolvedExecutorOptions(&unresolvedProgress{})
			executorOpts.Options.Validate = true

			err := rule.Compile(nil, executorOpts)
			require.ErrorContains(t, err, "unresolved variables")
			require.NoError(t, rule.unresolvedErr)
		})
	}
}
