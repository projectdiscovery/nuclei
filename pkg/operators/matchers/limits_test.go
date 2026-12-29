package matchers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCompileMatchersRefusesAnExpressionThatNestsPastTheLimit(t *testing.T) {
	deep := strings.Repeat("(", expressions.MaxNestingDepth+1) + "true" + strings.Repeat(")", expressions.MaxNestingDepth+1)

	var matcher Matcher
	require.NoError(t, yaml.Unmarshal([]byte(fmt.Sprintf("type: dsl\ndsl: [%q]\n", deep)), &matcher))

	err := matcher.CompileMatchers()
	require.ErrorContains(t, err, fmt.Sprintf("deeper than the limit of %d", expressions.MaxNestingDepth))
}
