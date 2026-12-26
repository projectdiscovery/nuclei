package http

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
)

// A raw request carries its body inside the raw text, so the authored text is
// the body when there is one and the raw request otherwise.
func TestAuthoredBodyTextPrefersTheBodyAndFallsBackToRaw(t *testing.T) {
	require.Equal(t, "body", authoredBodyText("body", "raw"))
	require.Equal(t, "raw", authoredBodyText("", "raw"))
	require.Empty(t, authoredBodyText("", ""))
}

// Every name the render substitutes is known to the authored-body check: the
// signature's own, the payloads the request declares and the template variables.
func TestAuthoredBodyKnownNamesCoversEverySubstitutedName(t *testing.T) {
	vars := &variables.Variable{}
	require.NoError(t, yamlutil.Unmarshal([]byte("myvar: value\n"), vars))

	known := authoredBodyKnownNames(
		map[string]interface{}{"region": "us-east-1"},
		map[string]interface{}{"token": "VAL"},
		map[string]interface{}{"p": []string{"value"}},
		vars,
	)

	for _, name := range []string{"region", "token", "p", "myvar"} {
		_, ok := known[name]
		require.True(t, ok, "%s must be known", name)
	}
	require.Len(t, known, 4)
}
