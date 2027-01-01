package javascript

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
)

func TestJavascriptMayReadTemplate(t *testing.T) {
	tests := []struct {
		name         string
		code         string
		preCondition string
		want         bool
	}{
		{
			name: "plain script",
			code: `module.exports = { success: true }`,
			want: false,
		},
		{
			name: "template property",
			code: `return { success: template.oast !== "" }`,
			want: true,
		},
		{
			name: "whole template object",
			code: `run(template)`,
			want: true,
		},
		{
			name: "template in comment",
			code: "// template\nreturn { success: true }",
			want: true,
		},
		{
			name: "template in string",
			code: `return { response: "template" }`,
			want: true,
		},
		{
			name:         "template in precondition",
			code:         `module.exports = { success: true }`,
			preCondition: `template.oast !== ""`,
			want:         true,
		},
		{
			name: "unicode escape",
			code: `return { success: \u0074emplate["oa\u0073t"] !== "" }`,
			want: true,
		},
		{
			name: "hex escape",
			code: `return { response: "\x74emplate" }`,
			want: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, javascriptMayReadTemplate(test.code, test.preCondition))
		})
	}
}

func TestGeneratorPayloadInteractshMarkerRendersBeforeArgs(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	request := &Request{
		Args: map[string]interface{}{
			"cb": "{{payload}}",
		},
		Payloads: map[string]interface{}{
			"payload": []string{"{{interactsh-url}}"},
		},
		Code: `module.exports = { success: true }`,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-payload-interactsh",
	})
	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err, "could not create interactsh client")
	t.Cleanup(func() {
		client.Close()
	})
	executerOpts.Interactsh = client

	require.NoError(t, request.Compile(executerOpts))

	payloadValue, ok := request.generator.NewIterator().Value()
	require.True(t, ok, "could not get generated payload value")

	payloadValues := generators.BuildPayloadFromOptions(options)
	renderedPayload, err := render.RenderMap(render.MapInput{
		Source:     payloadValue,
		Data:       payloadValues,
		Values:     generators.MergeMaps(payloadValue, payloadValues),
		Interactsh: request.options.Interactsh,
	})
	require.NoError(t, err, "could not render generated payload")
	require.Len(t, renderedPayload.InteractURLs, 1, "payload marker should allocate one interactsh URL")

	args, argURLs, err := request.evaluateArgs(renderedPayload.Values, executerOpts, false)
	require.NoError(t, err, "could not evaluate javascript args")
	require.Empty(t, argURLs, "already-rendered payload value should not allocate again from args")
	require.Equal(t, renderedPayload.InteractURLs[0], args["cb"])
	require.NotContains(t, args["cb"], "{{interactsh-url}}")
}

// The beautified script shown in results must keep BigInt literals intact.
func TestBeautifyKeepsBigIntLiterals(t *testing.T) {
	src := "const a = 0x44154dc9d4e63bdfn; const b = 1n + 2n; const s = 'v1 n'; w.WriteU64BE(0b101n); const m = 0o17 | 0b11;"
	got := beautifyJavascript(src)
	for _, literal := range []string{"0x44154dc9d4e63bdfn", "1n", "2n", "0b101n", "0o17", "0b11"} {
		require.Contains(t, got, literal)
	}
	require.Contains(t, got, "'v1 n'", "strings that only look like split literals are unchanged")
	require.NotContains(t, got, "bdf n")

	// a string holding the split form of a literal used elsewhere must not
	// be rewritten; the source is shown unbeautified instead
	tricky := "const a = '1n'; const s = ' 1 n'; const b = 1n;"
	require.Equal(t, tricky, beautifyJavascript(tricky))
}
