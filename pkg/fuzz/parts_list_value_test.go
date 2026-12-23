package fuzz

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestExecuteListValueUsesLastElement(t *testing.T) {
	const target = "http://127.0.0.1/list"

	items := []struct {
		name        string
		contentType string
		body        string
		expected    string
	}{
		{name: "json array", contentType: "application/json", body: `{"tag":["red","blue"]}`, expected: `{"tag":["red","bluezz"]}`},
		{name: "xml repeated element", contentType: "application/xml", body: `<r><tag>red</tag><tag>blue</tag></r>`, expected: `<r><tag>red</tag><tag>bluezz</tag></r>`},
		{
			name: "multipart file", contentType: "multipart/form-data; boundary=XX",
			body:     "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XX--\r\n",
			expected: "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhellozz\r\n--XX--\r\n",
		},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			rule := &Rule{
				Part: component.RequestBodyComponent,
				Type: "postfix",
				Mode: "single",
				Fuzz: SliceOrMapSlice{Value: []string{"zz"}},
			}
			require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
				Variables:  newFuzzTestVariables(),
				Options:    &types.Options{},
				Interactsh: &interactsh.Client{},
			}))

			req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(item.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", item.contentType)

			var got []string
			err = rule.Execute(&ExecuteRuleInput{
				Input:       contextargs.NewWithInput(context.Background(), target),
				BaseRequest: req,
				Callback: func(gr GeneratedRequest) bool {
					data, err := io.ReadAll(gr.Request.Body)
					require.NoError(t, err)
					got = append(got, string(data))
					return true
				},
			})
			require.NoError(t, err)
			require.Equal(t, []string{item.expected}, got)
		})
	}
}

func TestExecuteRestoresRepeatedHeader(t *testing.T) {
	const target = "http://127.0.0.1/list"

	rule := &Rule{
		Part: component.RequestHeaderComponent,
		Type: "postfix",
		Mode: "single",
		Keys: []string{"X-A", "X-B"},
		Fuzz: SliceOrMapSlice{Value: []string{"zz"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	// Headers are fuzzed in random order. Both are repeated, so the second
	// request always shows how the first header was restored.
	req.Header["X-A"] = []string{"a", "b"}
	req.Header["X-B"] = []string{"c", "d"}

	var got [][][]string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), target),
		BaseRequest: req,
		Callback: func(gr GeneratedRequest) bool {
			got = append(got, [][]string{gr.Request.Header.Values("X-A"), gr.Request.Header.Values("X-B")})
			return true
		},
	})
	require.NoError(t, err)
	require.ElementsMatch(t, [][][]string{
		{{"a", "bzz"}, {"c", "d"}},
		{{"a", "b"}, {"c", "dzz"}},
	}, got)
}
