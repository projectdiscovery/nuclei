package matchers

import (
	"encoding/json"
	"fmt"
	"testing"

	llmclient "github.com/projectdiscovery/nuclei/v3/pkg/operators/common/llm"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// minConfidencePtr sets the optional field the way a template does.
func minConfidencePtr(value float64) *float64 { return &value }

// The field documents its default as 0.5, so a template that leaves it out gets
// that floor and a verdict below it does not fire the matcher. A template that
// writes 0 asks for something different and gets it: any stated confidence
// counts. The type keeps the two apart, because reading a zero value to decide
// what the template asked for is what made an explicit 0 behave like 0.5.
func TestMatchLLMConfidenceFloorFollowsTheDocumentedDefault(t *testing.T) {
	tests := []struct {
		name     string
		floor    *float64
		stated   float64
		wantFire bool
	}{
		{"unset floor rejects a verdict below the default", nil, 0.3, false},
		{"unset floor accepts a verdict at the default", nil, 0.5, true},
		{"explicit zero floor accepts a low stated confidence", minConfidencePtr(0), 0.3, true},
		{"explicit zero floor accepts a stated zero", minConfidencePtr(0), 0, true},
		{"explicit floor rejects a lower stated confidence", minConfidencePtr(0.8), 0.7, false},
		{"explicit floor accepts a higher stated confidence", minConfidencePtr(0.8), 0.9, true},
		{"explicit floor at the top accepts only certainty", minConfidencePtr(1), 0.99, false},
		{"explicit floor at the top accepts certainty", minConfidencePtr(1), 1, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			m := llmMatcher("admin login form?")
			m.MinConfidence = test.floor
			m.SetLLMClient(&stubLLM{answer: fmt.Sprintf(`{"verdict":"yes","confidence":%v}`, test.stated)})

			ok, _ := m.MatchLLM("<form ...>", nil, nil)
			require.Equal(t, test.wantFire, ok)
		})
	}
}

// A verdict that states no confidence is not a verdict with confidence 0. It
// carries no number at all, so it cannot meet any floor, including the default.
func TestMatchLLMConfidenceMustBeStated(t *testing.T) {
	for name, floor := range map[string]*float64{
		"unset floor": nil,
		"zero floor":  minConfidencePtr(0),
		"high floor":  minConfidencePtr(0.9),
	} {
		t.Run(name, func(t *testing.T) {
			m := llmMatcher("admin login form?")
			m.MinConfidence = floor
			m.SetLLMClient(&stubLLM{answer: `{"verdict":"yes"}`})

			ok, _, audit := m.MatchLLMWithAudit("<form ...>", nil, nil)
			require.False(t, ok)
			require.NotNil(t, audit, "a verdict that states no confidence is still worth recording")
			require.Equal(t, "yes", audit.Verdict)
			require.Nil(t, audit.Confidence, "a missing confidence is not a stated zero")
		})
	}
}

// A stated confidence of 0 is a number, so it must reach the emitted audit
// instead of being dropped by omitempty the way an absent value is.
func TestMatchLLMWithAuditKeepsStatedZeroConfidence(t *testing.T) {
	m := llmMatcher("admin login form?")
	m.MinConfidence = minConfidencePtr(0)
	m.SetLLMClient(&stubLLM{answer: `{"verdict":"yes","confidence":0}`})

	ok, _, audit := m.MatchLLMWithAudit("<form ...>", nil, nil)
	require.True(t, ok)
	require.NotNil(t, audit)

	payload, err := json.Marshal(audit)
	require.NoError(t, err)
	var emitted map[string]interface{}
	require.NoError(t, json.Unmarshal(payload, &emitted))
	require.Contains(t, emitted, "confidence", "a stated zero must reach the emitted audit")
	require.Equal(t, float64(0), emitted["confidence"])
}

// A native judge reports a confidence as a number, so it always states one, and
// it is held to the same default floor a text verdict is.
func TestMatchLLMJudgeUsesTheDocumentedFloor(t *testing.T) {
	m := llmMatcher("is this an admin panel?")
	judge := &stubJudge{verdict: llmclient.Verdict{Label: "yes", Confidence: 0.1, Model: "judge-1"}}
	m.SetLLMClient(judge)

	ok, _, audit := m.MatchLLMWithAudit("<form ...>", nil, nil)
	require.False(t, ok, "a judge verdict below the default floor must not fire")
	require.NotNil(t, audit)
	require.InDelta(t, 0.1, *audit.Confidence, 1e-9)

	judge.verdict.Confidence = 0.6
	ok, _, audit = m.MatchLLMWithAudit("<form ...>", nil, nil)
	require.True(t, ok)
	require.NotNil(t, audit)
	require.InDelta(t, 0.6, *audit.Confidence, 1e-9)
}

// The default is the documented 0.5, kept in one place.
func TestMinConfidenceDefaultIsHalf(t *testing.T) {
	require.Equal(t, 0.5, defaultMinConfidence)
}

// The type has to keep an unset field apart from an explicit 0, which is what a
// template's YAML has to round-trip into.
func TestMinConfidenceDistinguishesUnsetFromZero(t *testing.T) {
	var unset Matcher
	require.NoError(t, yaml.Unmarshal([]byte("type: llm\nprompt: admin?\n"), &unset))
	require.Nil(t, unset.MinConfidence, "an omitted min-confidence must stay unset")

	var zero Matcher
	require.NoError(t, yaml.Unmarshal([]byte("type: llm\nprompt: admin?\nmin-confidence: 0\n"), &zero))
	require.NotNil(t, zero.MinConfidence, "an explicit 0 must not read as unset")
	require.Equal(t, 0.0, *zero.MinConfidence)

	var high Matcher
	require.NoError(t, yaml.Unmarshal([]byte("type: llm\nprompt: admin?\nmin-confidence: 0.8\n"), &high))
	require.NotNil(t, high.MinConfidence)
	require.Equal(t, 0.8, *high.MinConfidence)
}

// Validation still rejects a floor outside 0 to 1, and accepts the unset field.
func TestValidateLLMConfidenceBounds(t *testing.T) {
	for _, value := range []float64{-0.1, 1.1} {
		m := llmMatcher("admin login form?")
		m.MinConfidence = minConfidencePtr(value)
		require.ErrorContains(t, m.validateLLM(), "between 0 and 1", value)
	}

	for _, value := range []float64{0, 0.5, 1} {
		m := llmMatcher("admin login form?")
		m.MinConfidence = minConfidencePtr(value)
		require.NoError(t, m.validateLLM(), value)
	}

	unset := llmMatcher("admin login form?")
	require.NoError(t, unset.validateLLM(), "an unset floor is valid")
}
