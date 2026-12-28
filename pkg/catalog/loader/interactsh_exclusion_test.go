package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/stretchr/testify/require"
)

const oastTemplate = `id: oast-excluded

info:
  name: Needs an interaction URL
  author: pdteam
  severity: info

http:
  - raw:
      - |
        GET /?callback={{interactsh-url}} HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: word
        part: body
        words:
          - "never-there"
`

const oastMatcherTemplate = `id: oast-matcher-excluded

info:
  name: Reads interactions
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`

// TestLoadSkipsTemplatesThatNeedAnInteractionURLWhenInteractshIsOff covers a
// template the scan cannot run: with -no-interactsh there is no client, so every
// request of it fails before it leaves and the scan reports "no results found"
// over a template that never ran. The loader keeps other classes out of the run
// with an Excluded*TemplateStats line; a template that asks for an interaction
// URL belongs there too.
func TestLoadSkipsTemplatesThatNeedAnInteractionURLWhenInteractshIsOff(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "oast.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(oastTemplate), 0o600))

	store, _ := newValidateStore(t, "loader-interactsh-excluded", templatePath)
	store.config.ExecutorOptions.Options.NoInteractsh = true
	before := stats.GetValue(templates.ExcludedInteractshTemplateStats)
	require.NoError(t, store.Load())

	require.Empty(t, store.Templates(),
		"a template that needs an interaction URL cannot run without an interactsh client")
	require.Equal(t, before+1, stats.GetValue(templates.ExcludedInteractshTemplateStats),
		"the summary has to say how many templates were kept out for want of an interactsh client")
}

// TestLoadSkipsATemplateThatOnlyReadsInteractionsWhenInteractshIsOff covers the
// other half: a template whose requests ask for no interaction URL but whose
// matcher reads one still cannot run without a client, so it is kept out too.
func TestLoadSkipsATemplateThatOnlyReadsInteractionsWhenInteractshIsOff(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "oast-matcher.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(oastMatcherTemplate), 0o600))

	store, _ := newValidateStore(t, "loader-interactsh-matcher-excluded", templatePath)
	store.config.ExecutorOptions.Options.NoInteractsh = true
	before := stats.GetValue(templates.ExcludedInteractshTemplateStats)
	require.NoError(t, store.Load())

	require.Empty(t, store.Templates(),
		"a template that reads interactions cannot run without an interactsh client")
	require.Equal(t, before+1, stats.GetValue(templates.ExcludedInteractshTemplateStats))
}
