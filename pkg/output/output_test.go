package output

import (
	"fmt"
	"os"
	"path/filepath"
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
	require.Equal(t, "HTTP/1.1 ", TruncateResponse(utf8Resp, 10))
	require.Equal(t, "HTTP/1.1 ", TruncateResponse(utf8Resp, 11))
	require.Equal(t, "HTTP/1.1 €", TruncateResponse(utf8Resp, 12))

	// Binary data: non-UTF-8 bytes retain byte-based limit
	binaryResp := "HTTP/1.1 \x80\x81\x82\x83"
	require.Equal(t, "HTTP/1.1 \x80\x81", TruncateResponse(binaryResp, 11))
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

// A javascript result's request is the template script; it is shown as
// written while the response and other protocols are still redacted.
func TestStandardWriterKeepsJavascriptSource(t *testing.T) {
	w, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	w.DisableStdout = true

	const script = "const COOKIE = 'monster';\nres.cookie = COOKIE;\nExport(JSON.stringify(res));"
	js := &ResultEvent{Type: "javascript", Request: script, Response: "Cookie: session=abc"}
	httpEvent := &ResultEvent{Type: "http", Request: "GET / HTTP/1.1\r\nCookie: session=abc\r\n\r\n"}
	require.NoError(t, w.Write(js))
	require.NoError(t, w.Write(httpEvent))

	require.Equal(t, script, js.Request)
	require.Equal(t, "Cookie: ***", js.Response)
	require.Equal(t, "GET / HTTP/1.1\r\nCookie: ***\r\n\r\n", httpEvent.Request)

	// keys the user asked to redact still apply to the script
	w, err = NewStandardWriter(&types.Options{Redact: []string{"api_token"}})
	require.NoError(t, err)
	w.DisableStdout = true
	const withToken = "const api_token = 'secret-value';\nconst cookie = 'x';"
	js = &ResultEvent{Type: "javascript", Request: withToken}
	require.NoError(t, w.Write(js))
	require.NotContains(t, js.Request, "secret-value")
	require.Contains(t, js.Request, "const cookie = 'x';")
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

// TestDuplicateArtifactPathsAreRefused covers two flags naming one file: the
// results are written as the scan runs and Close opens the log that was never
// used over them, which would truncate the report.
func TestDuplicateArtifactPathsAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.jsonl")

	options := &types.Options{Output: path, ErrorLogFile: path}
	_, err := NewStandardWriter(options)
	require.ErrorContains(t, err, "cannot be the same path")

	options = &types.Options{Output: path, TraceLogFile: path}
	_, err = NewStandardWriter(options)
	require.ErrorContains(t, err, "cannot be the same path")

	// A link to the report is the same file, whatever its path says.
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	link := filepath.Join(t.TempDir(), "report-link.jsonl")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("this platform does not create symlinks here: %s", err)
	}

	options = &types.Options{Output: path, ErrorLogFile: link}
	_, err = NewStandardWriter(options)
	require.ErrorContains(t, err, "cannot be the same path")
}

func TestDuplicateArtifactPathsThroughASymlinkedParentAreRefused(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "real")
	require.NoError(t, os.Mkdir(dir, 0o700))
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skipf("this platform does not create symlinks here: %s", err)
	}

	report := filepath.Join(dir, "report.jsonl")
	log := filepath.Join(alias, "report.jsonl")
	_, err := os.Stat(report)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(log)
	require.ErrorIs(t, err, os.ErrNotExist)

	writer, err := NewStandardWriter(&types.Options{Output: report, ErrorLogFile: log})
	if err == nil {
		writer.Close()
	}
	require.ErrorContains(t, err, "cannot be the same path")

	distinct, err := NewStandardWriter(&types.Options{Output: report, ErrorLogFile: filepath.Join(alias, "different.jsonl")})
	require.NoError(t, err, "distinct files in the same resolved parent must still be allowed")
	distinct.Close()
}

// TestDuplicateArtifactPathsSkipsDevices covers -o /dev/stdout -elog /dev/stderr:
// both resolve to the same terminal, and a device has nothing to truncate, so
// the duplicate check must not refuse them.
func TestDuplicateArtifactPathsSkipsDevices(t *testing.T) {
	info, err := os.Stat(os.DevNull)
	if err != nil || info.Mode().IsRegular() {
		t.Skipf("%s is not a device on this platform", os.DevNull)
	}

	options := &types.Options{Output: os.DevNull, ErrorLogFile: os.DevNull}
	writer, err := NewStandardWriter(options)
	require.NoError(t, err, "a device has nothing to truncate")
	writer.Close()
	require.NoError(t, writer.Err(), "closing a report written to a device is not a failure")
}

// TestArtifactFailuresAreRecordedPerArtifact covers two artifacts failing in one
// request: each failure is kept under its own artifact, so the exit path reports
// both instead of the first one hiding the second.
func TestArtifactFailuresAreRecordedPerArtifact(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full is how a write fails without filling a disk")
	}

	options := &types.Options{
		Output:       filepath.Join(t.TempDir(), "report.jsonl"),
		TraceLogFile: "/dev/full",
		ErrorLogFile: "/dev/full",
	}
	writer, err := NewStandardWriter(options)
	require.NoError(t, err)
	t.Cleanup(writer.Close)

	// the trace write and the error-log write both fail on the device
	writer.Request("template.yaml", "https://example.com", "http", errors.New("request failed"))

	err = writer.Err()
	require.Error(t, err)
	require.Equal(t, 2, strings.Count(err.Error(), "no space left on device"),
		"each artifact keeps its own failure: %s", err)
}
