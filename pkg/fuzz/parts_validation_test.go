package fuzz

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

func newRuleExecutorOptions() *protocols.ExecutorOptions {
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	return &protocols.ExecutorOptions{
		Variables: templateVars,
		Constants: map[string]interface{}{},
		Options:   &types.Options{},
	}
}

// TestPartsRejectsUnknownPart covers the parts list. Every name in it has to be
// a part nuclei knows: the rule is applied by comparing the names against the
// components of the request, so a name that is not a part silently fuzzes
// nothing. The singular part field already fails compilation on an unknown
// name, and the list has to answer the same way.
func TestPartsRejectsUnknownPart(t *testing.T) {
	t.Run("known parts compile", func(t *testing.T) {
		rule := &Rule{
			Type:  "replace",
			Parts: []string{"query", "header", "body", "cookie", "path", "request"},
		}
		require.NoError(t, rule.Compile(nil, newRuleExecutorOptions()), "every name in parts is a real part")
	})

	t.Run("a name that is not a part fails compilation", func(t *testing.T) {
		rule := &Rule{
			Type:  "replace",
			Parts: []string{"query", "queries"},
		}
		err := rule.Compile(nil, newRuleExecutorOptions())
		require.Error(t, err, "a parts entry that names no part must fail compilation instead of being skipped")
		require.Contains(t, err.Error(), "queries", "the error names the entry that is not a part")
	})

	t.Run("a parts list of one name that is not a part fails compilation", func(t *testing.T) {
		rule := &Rule{
			Type:  "replace",
			Parts: []string{"url"},
		}
		err := rule.Compile(nil, newRuleExecutorOptions())
		require.Error(t, err, "a rule whose only part is not a part would fuzz nothing")
		require.Contains(t, err.Error(), "url", "the error names the entry that is not a part")
	})
}
