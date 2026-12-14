package templates_test

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// ParseTemplateFromReader has no file path to consult, but it must still honour
// the driving parser's strictness: a strict parser rejects an unknown field the
// same way it does for a template read from disk, whichever decoder path the
// template takes (with or without a preprocessor).
func TestParseTemplateFromReaderHonoursStrictSyntax(t *testing.T) {
	setup()

	const base = `id: reader-strict
info:
  name: reader strict
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    bogus_field: typo
    matchers:
      - type: word
        words:
          - HTTP
`

	tests := []struct {
		name   string
		source string
	}{
		{name: "plain", source: base},
		{name: "preprocessor", source: strings.Replace(base, "name: reader strict", "name: reader strict {{randstr}}", 1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			strictOpts := executerOpts.Copy()
			strictOpts.Parser = templates.NewParser()
			_, err := templates.ParseTemplateFromReader(strings.NewReader(tc.source), nil, strictOpts)
			require.ErrorContains(t, err, "bogus_field", "strict parser must reject the unknown field")

			laxOpts := executerOpts.Copy()
			laxParser := templates.NewParser()
			laxParser.NoStrictSyntax = true
			laxOpts.Parser = laxParser
			parsed, err := templates.ParseTemplateFromReader(strings.NewReader(tc.source), nil, laxOpts)
			require.NoError(t, err, "lax parser must still accept the unknown field")
			require.Equal(t, "reader-strict", parsed.ID)
		})
	}

	// An SDK caller sets the option on its own Options and leaves the engine's
	// parser strict, so the option has to be honoured on this path too.
	t.Run("sdk option without a lax parser", func(t *testing.T) {
		sdkOpts := executerOpts.Copy()
		sdkOpts.Parser = templates.NewParser()
		options := sdkOpts.Options.Copy()
		options.NoStrictSyntax = true
		sdkOpts.Options = options

		parsed, err := templates.ParseTemplateFromReader(strings.NewReader(base), nil, sdkOpts)
		require.NoError(t, err, "NoStrictSyntax on the options must be honoured")
		require.Equal(t, "reader-strict", parsed.ID)
	})
}
