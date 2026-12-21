package output

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
)

func TestStandardWriterRequest(t *testing.T) {
	t.Run("WithoutTraceAndError", func(t *testing.T) {
		w, err := NewStandardWriter(&types.Options{})
		require.NoError(t, err)
		require.NotPanics(t, func() {
			w.Request("path", "input", "http", nil)
			w.Close()
		})
	})

	t.Run("TraceAndErrorWithoutError", func(t *testing.T) {
		traceWriter := &testWriteCloser{}
		errorWriter := &testWriteCloser{}

		w, err := NewStandardWriter(&types.Options{})
		w.traceFile = traceWriter
		w.errorFile = errorWriter
		require.NoError(t, err)
		w.Request("path", "input", "http", nil)

		require.Equal(t, `{"template":"path","type":"http","input":"input","address":"input","error":"none"}`, traceWriter.String())
		require.Empty(t, errorWriter.String())
	})

	t.Run("ErrorWithWrappedError", func(t *testing.T) {
		errorWriter := &testWriteCloser{}

		w, err := NewStandardWriter(&types.Options{})
		w.errorFile = errorWriter
		require.NoError(t, err)
		w.Request(
			"misconfiguration/tcpconfig.yaml",
			"https://example.com/tcpconfig.html",
			"http",
			fmt.Errorf("GET https://example.com/tcpconfig.html/tcpconfig.html giving up after 2 attempts: %w", errors.New("context deadline exceeded (Client.Timeout exceeded while awaiting headers)")),
		)

		require.Equal(t, `{"template":"misconfiguration/tcpconfig.yaml","type":"http","input":"https://example.com/tcpconfig.html","address":"example.com:443","error":"cause=\"context deadline exceeded (Client.Timeout exceeded while awaiting headers)\"","kind":"unknown-error"}`, errorWriter.String())
	})
}

// Only the fields filled from a response are redacted; text the template wrote
// stays as it is, even next to a filled field.
func TestStandardWriterRedactsFilledInfo(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{Redact: goflags.StringSlice{"password"}})
	require.NoError(t, err)
	w.DisableStdout = true

	written := model.Info{Description: "login with password: {{password}}", Remediation: "Rotate the password: it is public"}
	filled := &ResultEvent{TemplateInfo: &written, Info: model.Info{Description: "login with password: admin", Remediation: written.Remediation}}
	static := &ResultEvent{Info: model.Info{Description: "send the password: header"}}
	require.NoError(t, w.Write(filled))
	require.NoError(t, w.Write(static))

	require.Equal(t, "login with password: ***", filled.Info.Description)
	require.Equal(t, "Rotate the password: it is public", filled.Info.Remediation)
	require.Equal(t, "send the password: header", static.Info.Description)
}

// Credential headers are masked by default; -no-redact keeps them while keys
// given with -redact are still masked.
func TestStandardWriterNoRedact(t *testing.T) {
	const request = "GET /?tracking=1&x=2 HTTP/1.1\r\nCookie: tracking=1; session=abc\r\nX-Token: secret\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc; Path=/\r\n\r\n"
	const curl = "curl -H 'Cookie: tracking=1; session=abc' https://example.com/?tracking=1&x=2"
	const matched = "https://example.com/?tracking=1&x=2"

	cases := []struct {
		name     string
		options  *types.Options
		request  string
		response string
		curl     string
		matched  string
	}{
		{
			"default", &types.Options{},
			"GET /?tracking=1&x=2 HTTP/1.1\r\nCookie: ***\r\nX-Token: secret\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: ***\r\n\r\n",
			"curl -H 'Cookie: ***' https://example.com/?tracking=1&x=2",
			matched,
		},
		{"no-redact", &types.Options{NoRedact: true}, request, response, curl, matched},
		{
			"no-redact with header key", &types.Options{NoRedact: true, Redact: goflags.StringSlice{"X-Token"}},
			"GET /?tracking=1&x=2 HTTP/1.1\r\nCookie: tracking=1; session=abc\r\nX-Token: ***\r\n\r\n",
			response, curl, matched,
		},
		// One cookie or query parameter is masked; its neighbours stay.
		{
			"no-redact with cookie key", &types.Options{NoRedact: true, Redact: goflags.StringSlice{"tracking"}},
			"GET /?tracking=***&x=2 HTTP/1.1\r\nCookie: tracking=***; session=abc\r\nX-Token: secret\r\n\r\n",
			response,
			"curl -H 'Cookie: tracking=***; session=abc' https://example.com/?tracking=***&x=2",
			"https://example.com/?tracking=***&x=2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := NewStandardWriter(tc.options)
			require.NoError(t, err)
			w.DisableStdout = true

			event := &ResultEvent{Request: request, Response: response, CURLCommand: curl, Matched: matched}
			require.NoError(t, w.Write(event))

			require.Equal(t, tc.request, event.Request)
			require.Equal(t, tc.response, event.Response)
			require.Equal(t, tc.curl, event.CURLCommand)
			require.Equal(t, tc.matched, event.Matched)
		})
	}
}

// A `;` inside a query value is part of the value; in a cookie header it is a delimiter.
func TestRedactKeepsSemicolonInsideValue(t *testing.T) {
	cases := map[string]string{
		"GET /?password=;s3cr3t&x=2 HTTP/1.1":             "GET /?password=***&x=2 HTTP/1.1",
		"GET /?password=a;b HTTP/1.1":                     "GET /?password=*** HTTP/1.1",
		"GET /?password=super;secret=hidden&x=1 HTTP/1.1": "GET /?password=***&x=1 HTTP/1.1",
		"https://example.com/?password=a;b":               "https://example.com/?password=***",
		"https://example.com/?password=a;session=abc":     "https://example.com/?password=***",
		"Cookie: password=x; session=abc\r\n":             "Cookie: password=***; session=abc\r\n",
		"Set-Cookie: password=x; Path=/; HttpOnly\r\n":    "Set-Cookie: password=***; Path=/; HttpOnly\r\n",
		"Set-Cookie: password=x; HttpOnly\r\n":            "Set-Cookie: password=***; HttpOnly\r\n",
		"password=a;b&user=u":                             "password=***&user=u",
		"curl -H 'Cookie: password=x; session=abc' 'https://example.com/?password=super;secret=hidden&x=1'": "curl -H 'Cookie: password=***; session=abc' 'https://example.com/?password=***&x=1'",
	}
	for in, want := range cases {
		require.Equal(t, want, redactKeys(in, []string{"password"}), in)
	}
}

// The mongo exporter serializes results with bson, which ignores json tags.
func TestResultEventKeepsTemplateInfoOutOfBSON(t *testing.T) {
	written := model.Info{Description: "{{host}} is exposed"}
	data, err := bson.Marshal(&ResultEvent{TemplateInfo: &written, Info: model.Info{Description: "example.com is exposed"}})
	require.NoError(t, err)

	var doc bson.M
	require.NoError(t, bson.Unmarshal(data, &doc))
	require.NotContains(t, doc, "templateinfo")
	require.Contains(t, doc, "info")
}

// Template YAML decodes nested maps with interface keys, in the info metadata and
// in the javascript args a result carries as its metadata.
func TestFormatJSONNestedYAMLMaps(t *testing.T) {
	var template struct {
		Info model.Info             `yaml:"info"`
		Args map[string]interface{} `yaml:"args"`
	}
	err := yaml.Unmarshal([]byte(`
info:
  name: Nested metadata
  author: repro
  severity: info
  metadata:
    labels:
      en: Hello
    items:
      - fr: Bonjour
args:
  Nested:
    en: Hello
`), &template)
	require.NoError(t, err)

	w, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	data, err := w.formatJSON(&ResultEvent{TemplateID: "nested-metadata", Info: template.Info, Metadata: template.Args})
	require.NoError(t, err)

	var decoded struct {
		Info struct {
			Metadata map[string]interface{} `json:"metadata"`
		} `json:"info"`
		Meta map[string]interface{} `json:"meta"`
	}
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, map[string]interface{}{
		"labels": map[string]interface{}{"en": "Hello"},
		"items":  []interface{}{map[string]interface{}{"fr": "Bonjour"}},
	}, decoded.Info.Metadata)
	require.Equal(t, map[string]interface{}{"Nested": map[string]interface{}{"en": "Hello"}}, decoded.Meta)
}

// -ms writes failed matches too; an http failure's response follows -rss like
// an http match's. 0 means no limit, and other protocols don't cut matches.
func TestWriteFailureTruncatesResponse(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\n\r\nresponse body content"
	tests := []struct {
		name         string
		protocol     string
		saveSize     int
		wantResponse string
	}{
		{"http with -rss", "http", 8, "HTTP/1.1"},
		{"http without limit", "http", 0, response},
		{"other protocol", "ssl", 8, response},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, err := NewStandardWriter(&types.Options{JSONL: true, MatcherStatus: true, ResponseSaveSize: tt.saveSize})
			require.NoError(t, err)
			outputFile := &testWriteCloser{}
			w.outputFile = outputFile
			w.DisableStdout = true

			require.NoError(t, w.WriteFailure(&InternalWrappedEvent{InternalEvent: InternalEvent{
				"template-id": "no-match",
				"type":        tt.protocol,
				"host":        "http://example.com",
				"response":    response,
			}}))

			var event struct {
				Response      string `json:"response"`
				MatcherStatus bool   `json:"matcher-status"`
			}
			require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(outputFile.String())), &event))
			require.False(t, event.MatcherStatus)
			require.Equal(t, tt.wantResponse, event.Response)
		})
	}
}

func TestTruncateResponseUTF8AndBinary(t *testing.T) {
	// "HTTP/1.1 " is 9 bytes; € is 3 bytes (E2 82 AC). Total: 12 bytes.
	utf8Resp := "HTTP/1.1 €"
	// Slicing at 10 or 11 cuts €; should back off to 9 bytes.
	require.Equal(t, "HTTP/1.1 ", truncateResponse(utf8Resp, 10))
	require.Equal(t, "HTTP/1.1 ", truncateResponse(utf8Resp, 11))
	require.Equal(t, "HTTP/1.1 €", truncateResponse(utf8Resp, 12))

	// Binary data: non-UTF-8 bytes retain byte-based limit
	binaryResp := "HTTP/1.1 \x80\x81\x82\x83"
	require.Equal(t, "HTTP/1.1 \x80\x81", truncateResponse(binaryResp, 11))
}

func TestWriteTruncatesAfterRedaction(t *testing.T) {
	// "X-Api-Key: a" (12 bytes) redacts to "X-Api-Key: ***" (14 bytes).
	// With ResponseSaveSize: 13, the output must not exceed 13 bytes.
	w, err := NewStandardWriter(&types.Options{JSONL: true, ResponseSaveSize: 13})
	require.NoError(t, err)
	outputFile := &testWriteCloser{}
	w.outputFile = outputFile
	w.DisableStdout = true

	require.NoError(t, w.Write(&ResultEvent{
		TemplateID: "test",
		Type:       "http",
		Response:   "X-Api-Key: a",
	}))

	var event struct {
		Response string `json:"response"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(outputFile.String())), &event))
	require.LessOrEqual(t, len(event.Response), 13)
	require.Equal(t, "X-Api-Key: **", event.Response)
}

type testWriteCloser struct {
	strings.Builder
}

func (w testWriteCloser) Close() error {
	return nil
}

func TestFormatJSONSanitizesNestedMetadataMaps(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)

	event := &ResultEvent{
		TemplateID: "nested-metadata",
		Type:       "file",
		Host:       "target",
		Matched:    "target/input.txt",
		Info: model.Info{
			Name: "Nested metadata",
			Metadata: map[string]interface{}{
				"labels": map[interface{}]interface{}{
					"en": "Hello",
					"nested_list": []interface{}{
						map[interface{}]interface{}{
							"inner_key": "inner_val",
						},
					},
				},
			},
		},
	}

	data, err := w.formatJSON(event)
	require.NoError(t, err, "formatJSON should not fail on nested map[interface{}]interface{} (#7971)")
	require.Contains(t, string(data), `"labels":{"en":"Hello","nested_list":[{"inner_key":"inner_val"}]}`)
}

// -omit-raw only drops the request and response from the emitted JSON line.
// The event is shared with the issue trackers and exporters that run after the
// writer, so they must still see both.
func TestWriteOmitRawKeepsRequestResponseOnEvent(t *testing.T) {
	newEvent := func() *ResultEvent {
		return &ResultEvent{
			TemplateID:    "omit-raw",
			Host:          "example.com",
			Request:       "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			Response:      "HTTP/1.1 200 OK\r\n\r\nbody",
			MatcherStatus: true,
		}
	}

	t.Run("omit raw", func(t *testing.T) {
		w, err := NewStandardWriter(&types.Options{JSONL: true, OmitRawRequests: true, NoColor: true})
		require.NoError(t, err)
		w.DisableStdout = true
		event := newEvent()

		line, err := w.formatJSON(event)
		require.NoError(t, err)
		require.NotContains(t, string(line), "GET / HTTP/1.1")
		require.NotContains(t, string(line), "body")

		require.NoError(t, w.Write(event))
		require.NotEmpty(t, event.Request, "request must survive for issue trackers and exporters")
		require.NotEmpty(t, event.Response, "response must survive for issue trackers and exporters")
	})

	t.Run("keep raw", func(t *testing.T) {
		w, err := NewStandardWriter(&types.Options{JSONL: true, NoColor: true})
		require.NoError(t, err)
		w.DisableStdout = true
		event := newEvent()

		line, err := w.formatJSON(event)
		require.NoError(t, err)
		require.Contains(t, string(line), "GET / HTTP/1.1")
		require.Contains(t, string(line), "body")
		require.NotEmpty(t, event.Request)
		require.NotEmpty(t, event.Response)
	})
}

// Metadata normalization is applied to the shared event with or without
// -omit-raw, so later consumers of the event see the same map types.
func TestFormatJSONNormalizesSharedMetadataWithOmitRaw(t *testing.T) {
	for _, omitRaw := range []bool{false, true} {
		w, err := NewStandardWriter(&types.Options{JSONL: true, OmitRawRequests: omitRaw, NoColor: true})
		require.NoError(t, err)
		event := &ResultEvent{
			TemplateID: "meta",
			Metadata:   map[string]interface{}{"nested": map[interface{}]interface{}{"k": "v"}},
		}
		_, err = w.formatJSON(event)
		require.NoError(t, err)
		require.Equal(t, map[string]interface{}{"k": "v"}, event.Metadata["nested"], "omitRaw=%v", omitRaw)
	}
}

// YAML decodes `.nan` and `.inf` in template metadata to non-finite floats,
// which encoding/json rejects. One such value used to fail the whole encode,
// so the finding was reported and then written nowhere with -json or -jsonl.
// The markdown report already writes those values as text.
func TestJSONOutputKeepsNonFiniteMetadata(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	outputFile := &testWriteCloser{}
	w.outputFile = outputFile
	w.DisableStdout = true

	event := &ResultEvent{
		TemplateID: "non-finite-metadata",
		Info: model.Info{Metadata: map[string]interface{}{
			"nan":  math.NaN(),
			"inf":  math.Inf(1),
			"ninf": math.Inf(-1),
			"ok":   1.5,
		}},
		Metadata: map[string]interface{}{"nested": []interface{}{math.NaN()}},
	}

	require.NoError(t, w.Write(event), "a non-finite metadata value must not fail the encode")
	data := []byte(outputFile.String())

	var decoded struct {
		Info struct {
			Metadata map[string]interface{} `json:"metadata"`
		} `json:"info"`
		Meta map[string]interface{} `json:"meta"`
	}
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, map[string]interface{}{
		"nan":  "NaN",
		"inf":  "+Inf",
		"ninf": "-Inf",
		"ok":   1.5,
	}, decoded.Info.Metadata)
	require.Equal(t, map[string]interface{}{"nested": []interface{}{"NaN"}}, decoded.Meta)
}

// A metadata map can hold both an int key 1 and a string key "1". Stringifying
// every key before the screen and markdown renderers see the map makes one of
// the two entries disappear, and the report loses a value.
func TestWriteKeepsDistinctMetadataKeys(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	w.DisableStdout = true

	event := &ResultEvent{
		TemplateID: "distinct-metadata-keys",
		Info: model.Info{Metadata: map[string]interface{}{
			"legacy": map[interface{}]interface{}{1: "int-key", "1": "string-key", "nan": math.NaN()},
		}},
	}
	require.NoError(t, w.Write(event))

	legacy, ok := event.Info.Metadata["legacy"].(map[interface{}]interface{})
	require.True(t, ok, "keys keep their types")
	require.Len(t, legacy, 3, "no entry is lost")
	require.Equal(t, "int-key", legacy[1])
	require.Equal(t, "string-key", legacy["1"])
	require.Equal(t, "NaN", legacy["nan"])

	// A finite float32 is not a value this pass needs to touch: widening it to
	// float64 changes how it prints (float32(0.1) becomes 0.10000000149011612).
	event.Info.Metadata["ratio"] = float32(0.1)
	require.NoError(t, w.Write(event))

	ratio, ok := event.Info.Metadata["ratio"].(float32)
	require.True(t, ok, "a finite float32 keeps its type")
	require.Equal(t, float32(0.1), ratio)
	require.Equal(t, "0.1", types.ToString(event.Info.Metadata["ratio"]))

	// The JSON encoder rejects a map whose keys print alike, so the float32
	// check runs on metadata that has no such pair.
	w.json = true
	outputFile := &testWriteCloser{}
	w.outputFile = outputFile
	require.NoError(t, w.Write(&ResultEvent{
		TemplateID: "finite-float32-metadata",
		Info: model.Info{Metadata: map[string]interface{}{
			"ratio": float32(0.1),
			"nan":   math.NaN(),
		}},
	}))
	data := outputFile.String()
	require.Contains(t, data, `"ratio":0.1`, "json prints the value the way it did before")
	require.NotContains(t, data, "0.100000001")
}

// The metadata pass runs for every result, so a template whose metadata needs
// no change must not pay for a copy of it.
func BenchmarkSanitizeNonFiniteMetadata(b *testing.B) {
	metadata := map[string]interface{}{
		"refs":   []interface{}{"https://a.example", "https://b.example"},
		"ports":  []interface{}{80, 443},
		"extra":  map[string]interface{}{"b": 2, "a": "q|r"},
		"legacy": map[interface{}]interface{}{"k": []interface{}{1, 2}},
		"tags":   []string{"one", "two"},
		"ratio":  float32(0.1),
		"weight": 1.5,
	}
	b.ReportAllocs()
	for b.Loop() {
		if got := sanitizeNonFiniteMetadata(metadata); len(got) != len(metadata) {
			b.Fatalf("metadata lost entries")
		}
	}
}

// A NaN key is not equal to itself, so a map carrying one cannot be copied and
// then patched: the patch adds a second entry instead of replacing the first.
func TestWriteKeepsNaNKeyedMetadataToOneEntry(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	w.DisableStdout = true

	event := &ResultEvent{
		TemplateID: "nan-key-metadata",
		Info: model.Info{Metadata: map[string]interface{}{
			"legacy": map[interface{}]interface{}{math.NaN(): math.NaN(), "k": 1},
		}},
	}
	require.NoError(t, w.Write(event))

	legacy, ok := event.Info.Metadata["legacy"].(map[interface{}]interface{})
	require.True(t, ok)
	require.Len(t, legacy, 2, "the NaN entry is replaced, not duplicated")
}

// A non-finite float can sit inside a typed container, which the generic
// recursion never reaches: []float64, an array, or a typed map. Each of them
// must reach the output as text instead of failing the encode.
func TestNonFiniteValuesInTypedContainersAreWrittenAsText(t *testing.T) {
	cases := []struct {
		name     string
		metadata map[string]interface{}
	}{
		{"typed slice", map[string]interface{}{"samples": []float64{math.NaN(), 1}}},
		{"typed array", map[string]interface{}{"samples": [2]float64{1, math.Inf(1)}}},
		{"typed map", map[string]interface{}{"samples": map[string]float64{"x": math.NaN()}}},
		{"typed float32 slice", map[string]interface{}{"samples": []float32{float32(math.Inf(-1))}}},
		{"nested typed slice", map[string]interface{}{"outer": []interface{}{[]float64{math.NaN()}}}},
		{"typed map in a typed slice", map[string]interface{}{"outer": []map[string]float64{{"x": math.NaN()}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := NewStandardWriter(&types.Options{})
			require.NoError(t, err)
			w.DisableStdout = true

			// The JSON encoder rejects a non-finite float, so one such value fails
			// the whole encode: the finding is reported and then written nowhere
			// with -json or -jsonl.
			w.json = true
			outputFile := &testWriteCloser{}
			w.outputFile = outputFile

			event := &ResultEvent{TemplateID: "typed-containers", Info: model.Info{Metadata: tc.metadata}}
			require.NoError(t, w.Write(event), "the finding must not be dropped")
			require.Regexp(t, `"(NaN|\+Inf|-Inf)"`, outputFile.String(), "the value is written as text")
		})
	}
}
