package protocols

import (
	"context"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func confidencePtr(value float64) *float64 { return &value }

func TestLLMAuditForResolvesByMatcherName(t *testing.T) {
	first := &matchers.LLMAudit{Verdict: "yes", Confidence: confidencePtr(0.9)}
	second := &matchers.LLMAudit{Verdict: "no", Confidence: confidencePtr(0.2)}
	data := map[string]interface{}{
		LLMAuditKey: map[string]*matchers.LLMAudit{"stack-trace": first, "debug-page": second},
	}

	require.Same(t, first, LLMAuditFor(data, "stack-trace"))
	require.Same(t, second, LLMAuditFor(data, "debug-page"))
	// Ambiguous rather than wrong: with several audits and no name to go on,
	// attaching one of them would attribute a verdict to the wrong matcher.
	require.Nil(t, LLMAuditFor(data, ""))
}

func TestLLMAuditForFallsBackToTheOnlyAudit(t *testing.T) {
	only := &matchers.LLMAudit{Verdict: "yes", Confidence: confidencePtr(0.9)}
	data := map[string]interface{}{
		LLMAuditKey: map[string]*matchers.LLMAudit{"": only},
	}

	require.Same(t, only, LLMAuditFor(data, "unnamed-matcher"))
}

func TestLLMAuditForWithoutAudits(t *testing.T) {
	require.Nil(t, LLMAuditFor(map[string]interface{}{}, "any"))
	require.Nil(t, LLMAuditFor(map[string]interface{}{LLMAuditKey: map[string]*matchers.LLMAudit{}}, "any"))
}

// Only findings the model produced carry the block; everything else stays as it
// was, so the field never appears on a pattern match.
func TestResultEventOmitsLLMWhenAbsent(t *testing.T) {
	event := &output.ResultEvent{TemplateID: "plain"}
	require.Nil(t, event.LLM)
}

// Recording creates the map on first use as a fallback when Execute did not
// seed one. Prefer the Execute seed when dynamic extractors may MergeMaps.
func TestRecordLLMAuditCreatesTheMapOnFirstUse(t *testing.T) {
	data := map[string]interface{}{}
	matcher := &matchers.Matcher{Name: "stack-trace"}
	audit := &matchers.LLMAudit{Verdict: "yes"}

	RecordLLMAudit(data, matcher, audit)
	require.Same(t, audit, LLMAuditFor(data, "stack-trace"))

	require.NotPanics(t, func() {
		RecordLLMAudit(nil, matcher, audit)
	})
}

func TestAttachLLMAuditsReadsSeedSharedAcrossMerge(t *testing.T) {
	audit := &matchers.LLMAudit{Verdict: "yes"}
	event := map[string]interface{}{LLMAuditKey: make(map[string]*matchers.LLMAudit)}
	merged := make(map[string]interface{}, len(event)+1)
	for k, v := range event {
		merged[k] = v
	}
	merged["token"] = "from-extractor"

	RecordLLMAudit(merged, &matchers.Matcher{Name: "stack-trace"}, audit)
	results := AttachLLMAudits([]*output.ResultEvent{{MatcherName: "stack-trace"}}, event)
	require.Same(t, audit, results[0].LLM)
}

// Two llm matchers on one response keep their audits apart: each is keyed by
// the display name its result carries, not the raw matcher name — which is
// empty for both when the template leaves them unnamed, and was previously a
// shared "" key the second audit wrote over the first.
func TestLLMAuditKeepsUnnamedMatchersApart(t *testing.T) {
	stub := &stubLLM{answer: `{"verdict":"yes","confidence":0.95,"evidence":"e"}`}
	m1 := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "first check"}
	m2 := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "second check"}
	compiled := &operators.Operators{
		Matchers:          []*matchers.Matcher{m1, m2},
		MatchersCondition: "and",
	}
	executerOpts := &ExecutorOptions{Options: &types.Options{Vars: goflags.RuntimeMap{}}, LLMClient: stub}
	BindLLMOperators(compiled, executerOpts)

	data := map[string]interface{}{"response": "some body"}
	matchFunc := func(d map[string]interface{}, m *matchers.Matcher) (bool, []string) {
		return MakeDefaultMatchFuncWithExecutorOptions(d, m, executerOpts)
	}

	result, matched := compiled.Execute(data, matchFunc, nil, true)
	require.True(t, matched)
	require.True(t, result.Matched)
	require.Equal(t, 2, stub.calls, "both llm matchers run under AND")

	first, second := LLMAuditFor(data, "llm-1"), LLMAuditFor(data, "llm-2")
	require.NotNil(t, first, "the first llm matcher's audit must survive its sibling")
	require.NotNil(t, second)
	require.NotEqual(t, first.PromptHash, second.PromptHash, "each audit records its own matcher's prompt")
	// No single audit describes the conjunction: with no name to go on,
	// attaching either would attribute a verdict to the wrong matcher.
	require.Nil(t, LLMAuditFor(data, ""))
	// Debug results name their matcher, so each resolves its own audit.
	require.Contains(t, result.Matches, "llm-1")
	require.Contains(t, result.Matches, "llm-2")
}

// A lone unnamed llm matcher still attaches: its result carries no matcher
// name, and the only-audit fallback resolves it.
func TestLLMAuditSingleUnnamedMatcherStillResolves(t *testing.T) {
	stub := &stubLLM{answer: `{"verdict":"yes","confidence":0.9,"evidence":"e"}`}
	matcher := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "only check"}
	compiled := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	executerOpts := &ExecutorOptions{Options: &types.Options{Vars: goflags.RuntimeMap{}}, LLMClient: stub}
	BindLLMOperators(compiled, executerOpts)

	data := map[string]interface{}{"response": "some body"}
	matchFunc := func(d map[string]interface{}, m *matchers.Matcher) (bool, []string) {
		return MakeDefaultMatchFuncWithExecutorOptions(d, m, executerOpts)
	}

	_, matched := compiled.Execute(data, matchFunc, nil, false)
	require.True(t, matched)
	require.NotNil(t, LLMAuditFor(data, ""), "a lone unnamed matcher's audit still reaches its nameless result")
}

// sequenceLLM answers each call from a list, in order.
type sequenceLLM struct {
	answers []string
	calls   int
}

func (s *sequenceLLM) Complete(_ context.Context, _ string, _ bool) (string, error) {
	answer := s.answers[s.calls]
	s.calls++
	return answer, nil
}

// Default OR, no -debug, two unnamed llm matchers: the first rejects and the
// second accepts. The finding has no matcher name and must carry the second
// matcher's audit, the one that decided it.
func TestLLMAuditNonDebugORKeepsDecidingAudit(t *testing.T) {
	stub := &sequenceLLM{answers: []string{
		`{"verdict":"no","confidence":0.95,"evidence":"e1"}`,
		`{"verdict":"yes","confidence":0.95,"evidence":"e2"}`,
	}}
	m1 := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "first check"}
	m2 := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "second check"}
	compiled := &operators.Operators{Matchers: []*matchers.Matcher{m1, m2}, MatchersCondition: "or"}
	require.NoError(t, compiled.Compile())
	executerOpts := &ExecutorOptions{Options: &types.Options{Vars: goflags.RuntimeMap{}}, LLMClient: stub}
	BindLLMOperators(compiled, executerOpts)
	require.Equal(t, matchers.ORCondition, compiled.GetMatchersCondition())

	data := map[string]interface{}{"response": "some body"}
	matchFunc := func(d map[string]interface{}, m *matchers.Matcher) (bool, []string) {
		return MakeDefaultMatchFuncWithExecutorOptions(d, m, executerOpts)
	}
	result, matched := compiled.Execute(data, matchFunc, nil, false)
	require.True(t, matched)
	require.Equal(t, 2, stub.calls)
	require.Empty(t, result.Matches, "an unnamed OR result carries no matcher name")

	results := AttachLLMAudits([]*output.ResultEvent{{TemplateID: "t"}}, data)
	require.NotNil(t, results[0].LLM, "the llm field must not be dropped")
	require.Same(t, LLMAuditFor(data, "llm-2"), results[0].LLM, "the deciding matcher is the second one")
	require.Equal(t, "yes", results[0].LLM.Verdict)
}
