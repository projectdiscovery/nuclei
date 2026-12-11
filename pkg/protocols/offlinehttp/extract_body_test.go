package offlinehttp //nolint:testpackage // it builds the unexported Request

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestOfflineHTTPBodyExtractors covers a response template that extracts from a
// saved response. Every extractor type the file protocol handles has to work
// here too: the same template extracts on a live http response, so a saved
// response has to produce the same value instead of a finding with no extracted
// result. json and xpath fell through to a nil map and contributed nothing.
func TestOfflineHTTPBodyExtractors(t *testing.T) {
	tests := []struct {
		name      string
		header    string
		body      string
		match     string
		extractor *extractors.Extractor
		want      string
	}{
		{
			name:  "regex",
			body:  "id=42",
			match: "id=",
			want:  "42",
			extractor: &extractors.Extractor{
				Part:  "body",
				Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex: []string{`[0-9]+`},
			},
		},
		{
			name:   "kval",
			header: "Content-Type: application/json\r\n",
			body:   `{"user":{"name":"admin"}}`,
			match:  "admin",
			want:   "application/json",
			extractor: &extractors.Extractor{
				Part: "header",
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.KValExtractor},
				KVal: []string{"content_type"},
			},
		},
		{
			name:  "json",
			body:  `{"user":{"name":"admin"}}`,
			match: "admin",
			want:  "admin",
			extractor: &extractors.Extractor{
				Part: "body",
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				JSON: []string{".user.name"},
			},
		},
		{
			name:  "xpath",
			body:  `<html><body><h1>admin panel</h1></body></html>`,
			match: "admin",
			want:  "admin panel",
			extractor: &extractors.Extractor{
				Part:  "body",
				Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.XPathExtractor},
				XPath: []string{"/html/body/h1"},
			},
		},
		{
			name:  "dsl",
			body:  "admin",
			match: "admin",
			want:  "ADMIN",
			extractor: &extractors.Extractor{
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
				DSL:  []string{`to_upper('admin')`},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			request := &Request{}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "offline-body-extract-" + tt.name,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
			})
			ops := &operators.Operators{
				Matchers: []*matchers.Matcher{{
					Part:  "body",
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Words: []string{tt.match},
				}},
				Extractors: []*extractors.Extractor{tt.extractor},
			}
			require.NoError(t, ops.Compile())
			executerOpts.Operators = []*operators.Operators{ops}
			require.NoError(t, request.Compile(executerOpts))

			path := filepath.Join(t.TempDir(), "response.txt")
			raw := fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s", tt.header, len(tt.body), tt.body)
			require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))

			var results []*output.ResultEvent
			require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(event *output.InternalWrappedEvent) {
				results = append(results, event.Results...)
			}))
			require.Len(t, results, 1, "the response did not produce one result")
			require.Equal(t, []string{tt.want}, results[0].ExtractedResults, "the %s extractor did not extract from the saved response", tt.name)
		})
	}
}
