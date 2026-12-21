package templates_test

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/stretchr/testify/require"
)

const strictSyntaxReaderTemplate = `id: strict-syntax-reader

info:
  name: Strict Syntax Reader
  author: pdteam
  severity: info

unknown-field: value

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// A template read from a reader must follow the same strict syntax setting as
// one read from a file: unknown fields are rejected when strict syntax is on
// and accepted when it is off.
func TestParseTemplateFromReaderFollowsStrictSyntax(t *testing.T) {
	previous := yaml.StrictSyntax
	t.Cleanup(func() {
		yaml.StrictSyntax = previous
	})

	options := testutils.DefaultOptions.Copy()
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	executerOptions := testutils.NewMockExecuterOptions(options, nil)

	yaml.StrictSyntax = true
	_, err := templates.ParseTemplateFromReader(strings.NewReader(strictSyntaxReaderTemplate), nil, executerOptions)
	require.ErrorContains(t, err, "unknown-field")

	// With strict syntax off the unknown field is accepted, so any error from
	// the later compile step is unrelated to it.
	yaml.StrictSyntax = false
	_, err = templates.ParseTemplateFromReader(strings.NewReader(strictSyntaxReaderTemplate), nil, executerOptions)
	if err != nil {
		require.NotContains(t, err.Error(), "unknown-field")
	}
}
