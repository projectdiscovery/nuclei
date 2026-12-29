package extractors

import (
	"fmt"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCompileExtractorsRefusesAnExpressionThatNestsPastTheLimit(t *testing.T) {
	deep := strings.Repeat("(", expressions.MaxNestingDepth+1) + "body" + strings.Repeat(")", expressions.MaxNestingDepth+1)

	var extractor Extractor
	require.NoError(t, yaml.Unmarshal([]byte(fmt.Sprintf("type: dsl\ndsl: [%q]\n", deep)), &extractor))

	err := extractor.CompileExtractors()
	require.ErrorContains(t, err, fmt.Sprintf("deeper than the limit of %d", expressions.MaxNestingDepth))
}
