package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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

// TestLoadSkipsEveryShapeOfInteractshDependency covers the places a request can
// carry the marker, and the one place it must not be read as one: a DSL string
// that mentions the word but reads the response body.
func TestLoadSkipsEveryShapeOfInteractshDependency(t *testing.T) {
	fixtures := []struct {
		name     string
		content  string
		excluded bool
		enable   func(*types.Options)
	}{
		{
			name: "body.yaml",
			content: `id: oast-body
info:
  name: Body marker
  author: pdteam
  severity: info
http:
  - method: POST
    path:
      - "{{BaseURL}}"
    body: "callback={{interactsh-url}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
		},
		{
			name: "header.yaml",
			content: `id: oast-header
info:
  name: Header marker
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    headers:
      X-Callback: "{{interactsh-url}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
		},
		{
			name: "payload.yaml",
			content: `id: oast-payload
info:
  name: Payload marker
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/?c={{p}}"
    payloads:
      p:
        - "{{interactsh-url}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
		},
		{
			name: "annotation.yaml",
			content: `id: oast-annotation
info:
  name: SNI annotation
  author: pdteam
  severity: info
http:
  - raw:
      - |
        @tls-sni: interactsh-url
        GET / HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
		},
		{
			name: "network-matcher.yaml",
			content: `id: net-matcher
info:
  name: Network matcher on an interaction part
  author: pdteam
  severity: info
tcp:
  - inputs:
      - data: "PING\r\n"
    host:
      - "{{Hostname}}"
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`,
			excluded: true,
		},
		{
			name: "fuzz-rule.yaml",
			content: `id: fuzz-marker
info:
  name: Marker in a fuzzing rule
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    fuzzing:
      - part: query
        type: replace
        mode: single
        fuzz:
          - "{{interactsh-url}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
			enable:   func(options *types.Options) { options.DAST = true },
		},
		{
			name: "network-payload.yaml",
			content: `id: net-payload
info:
  name: Marker reached through a payload
  author: pdteam
  severity: info
tcp:
  - inputs:
      - data: "{{callback}}\r\n"
    host:
      - "{{Hostname}}"
    payloads:
      callback:
        - "{{interactsh-url}}"
`,
			excluded: true,
		},
		{
			name: "headless-marker.yaml",
			content: `id: headless-marker
info:
  name: Marker in a headless step
  author: pdteam
  severity: info
headless:
  - steps:
      - action: navigate
        args:
          url: "{{interactsh-url}}"
`,
			excluded: true,
			enable:   func(options *types.Options) { options.Headless = true },
		},
		{
			name: "raw-body-annotation.yaml",
			content: `id: raw-body-annotation
info:
  name: Raw request whose body mentions the annotation
  author: pdteam
  severity: info
http:
  - raw:
      - |
        POST / HTTP/1.1
        Host: {{Hostname}}
        Content-Length: 25

        @tls-sni: interactsh-url
    matchers:
      - type: status
        status: [200]
`,
			excluded: false,
		},
		{
			name: "variables.yaml",
			content: `id: variable-marker
info:
  name: Marker behind a template variable
  author: pdteam
  severity: info
variables:
  callback: "{{interactsh-url}}"
http:
  - method: GET
    path:
      - "{{BaseURL}}/?c={{callback}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: true,
		},
		{
			name: "variable-overridden.yaml",
			content: `id: variable-overridden
info:
  name: Marker in a variable the command line replaces
  author: pdteam
  severity: info
variables:
  callback: "{{interactsh-url}}"
http:
  - method: GET
    path:
      - "{{BaseURL}}/?c={{callback}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: false,
			enable: func(options *types.Options) {
				_ = options.Vars.Set("callback=example.test")
			},
		},
		{
			name: "dsl-quoted-part.yaml",
			content: `id: dsl-quoted-part
info:
  name: DSL that compares against a part name
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: dsl
        dsl:
          - "contains(body, 'interactsh_protocol')"
`,
			excluded: false,
		},
		{
			name: "headless-payload.yaml",
			content: `id: headless-payload
info:
  name: Marker reached through a headless payload
  author: pdteam
  severity: info
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}/{{callback}}"
    payloads:
      callback:
        - "{{interactsh-url}}"
`,
			excluded: true,
			enable:   func(options *types.Options) { options.Headless = true },
		},
		{
			name: "body-annotation-text.yaml",
			content: `id: body-annotation
info:
  name: Body that mentions the annotation
  author: pdteam
  severity: info
http:
  - method: POST
    path:
      - "{{BaseURL}}"
    body: "@tls-sni: interactsh-url"
    matchers:
      - type: status
        status: [200]
`,
			excluded: false,
		},
		{
			name: "dsl-literal.yaml",
			content: `id: dsl-literal
info:
  name: DSL mentions the word
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: dsl
        dsl:
          - "contains(body, 'interactsh')"
`,
			excluded: false,
		},
		{
			name: "plain.yaml",
			content: `id: plain
info:
  name: Plain
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status: [200]
`,
			excluded: false,
		},
	}

	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), fixture.name)
			require.NoError(t, os.WriteFile(path, []byte(fixture.content), 0o600))

			store, _ := newValidateStore(t, "loader-interactsh-"+fixture.name, path)
			store.config.ExecutorOptions.Options.NoInteractsh = true
			if fixture.enable != nil {
				fixture.enable(store.config.ExecutorOptions.Options)
			}
			before := stats.GetValue(templates.ExcludedInteractshTemplateStats)
			require.NoError(t, store.Load())

			if fixture.excluded {
				require.Empty(t, store.Templates(), "this template needs an interactsh client")
				require.Equal(t, before+1, stats.GetValue(templates.ExcludedInteractshTemplateStats),
					"the template has to be counted once as kept out")
				return
			}

			require.Len(t, store.Templates(), 1, "this template does not need an interactsh client")
			require.Equal(t, before, stats.GetValue(templates.ExcludedInteractshTemplateStats))
		})
	}
}
