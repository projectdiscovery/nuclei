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

func TestExecuteXMLBodyEscapesOriginalAndKeepsPayload(t *testing.T) {
	const (
		target   = "http://127.0.0.1/xml"
		body     = `<r><a>x &amp; y</a><b>1</b></r>`
		xinclude = `<asd xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></asd>`
		xxe      = `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>&xxe;`
	)

	items := []struct {
		name         string
		body         string
		ruleType     string
		replaceRegex string
		payload      string
		expected     string
	}{
		{name: "prefix", ruleType: "prefix", payload: "'", expected: `<r><a>'x &amp; y</a><b>1</b></r>`},
		{name: "postfix", ruleType: "postfix", payload: "'", expected: `<r><a>x &amp; y'</a><b>1</b></r>`},
		{name: "infix", ruleType: "infix", payload: "'", expected: `<r><a>x '&amp; y</a><b>1</b></r>`},
		{name: "replace-regex", ruleType: "replace-regex", replaceRegex: "y$", payload: "<z/>", expected: `<r><a>x &amp; <z/></a><b>1</b></r>`},
		{name: "replace-regex capture", ruleType: "replace-regex", replaceRegex: "(x & y)", payload: "${1}<z/>", expected: `<r><a>x &amp; y<z/></a><b>1</b></r>`},
		{name: "replace-regex matching original", body: `<r><a>&amp;amp;p</a><b>1</b></r>`, ruleType: "replace-regex", replaceRegex: "amp;p", payload: "p", expected: `<r><a>&amp;p</a><b>1</b></r>`},
		{name: "replace xinclude", ruleType: "replace", payload: xinclude, expected: `<r><a>` + xinclude + `</a><b>1</b></r>`},
		{name: "postfix xxe", ruleType: "postfix", payload: xxe, expected: `<r><a>x &amp; y` + xxe + `</a><b>1</b></r>`},
		{name: "replace plain ampersand", ruleType: "replace", payload: "a & b", expected: `<r><a>a &amp; b</a><b>1</b></r>`},
		{name: "replace linked issue payload", ruleType: "replace", payload: `"><x>&`, expected: `<r><a>"&gt;&lt;x&gt;&amp;</a><b>1</b></r>`},
		{name: "replace entity payload", ruleType: "replace", payload: "&xxe;", expected: `<r><a>&xxe;</a><b>1</b></r>`},
		{name: "replace tag breakout payload", ruleType: "replace", payload: `</b><admin>1</admin><b>`, expected: `<r><a></b><admin>1</admin><b></a><b>1</b></r>`},
		{name: "replace cdata payload", ruleType: "replace", payload: `<![CDATA[a & b]]>suffix`, expected: `<r><a><![CDATA[a & b]]>suffix</a><b>1</b></r>`},
		{name: "replace-regex template markup", body: `<r><a>a b</a><b>1</b></r>`, ruleType: "replace-regex", replaceRegex: "(a) (b)", payload: `<${1}/>`, expected: `<r><a><a/></a><b>1</b></r>`},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			rule := &Rule{
				Part:         component.RequestBodyComponent,
				Type:         item.ruleType,
				Mode:         "single",
				Keys:         []string{"r~a~#text"},
				ReplaceRegex: item.replaceRegex,
				Fuzz:         SliceOrMapSlice{Value: []string{item.payload}},
			}
			require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
				Variables:  newFuzzTestVariables(),
				Options:    &types.Options{},
				Interactsh: &interactsh.Client{},
			}))

			itemBody := body
			if item.body != "" {
				itemBody = item.body
			}
			req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(itemBody))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/xml")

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

type orderedBodyComponent struct {
	*component.Body
	keys []string
}

func (c *orderedBodyComponent) Iterate(callback func(key string, value interface{}) error) error {
	values := make(map[string]interface{})
	if err := c.Body.Iterate(func(key string, value interface{}) error {
		values[key] = value
		return nil
	}); err != nil {
		return err
	}
	for _, key := range c.keys {
		value, ok := values[key]
		if !ok {
			continue
		}
		if err := callback(key, value); err != nil {
			return err
		}
	}
	return nil
}

func TestExecuteXMLBodyRestoresRepeatedElement(t *testing.T) {
	const (
		target = "http://127.0.0.1/xml"
		body   = `<r><a>x &amp; y</a><a>z</a><c>1</c></r>`
	)
	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Keys: []string{"r~a", "r~c~#text"},
		Fuzz: SliceOrMapSlice{Value: []string{"'"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	err = rule.executePartComponentOnValues(input, "'", "'", &orderedBodyComponent{
		Body: bodyComponent,
		keys: []string{"r~a", "r~c~#text"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		`<r><a>x &amp; y</a><a>'</a><c>1</c></r>`,
		`<r><a>x &amp; y</a><a>z</a><c>'</c></r>`,
	}, got)
}

func TestExecuteXMLBodyRestoresRepeatedElementOnKV(t *testing.T) {
	const (
		target = "http://127.0.0.1/xml"
		body   = `<r><a>x &amp; y</a><a>z</a><c>1</c></r>`
	)
	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	ordered := &orderedBodyComponent{
		Body: bodyComponent,
		keys: []string{"r~a", "r~c~#text"},
	}
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a", Value: "'"}, ordered))
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~c~#text", Value: `"`}, ordered))
	require.Equal(t, []string{
		`<r><a>x &amp; y</a><a>'</a><c>1</c></r>`,
		`<r><a>x &amp; y</a><a>z</a><c>"</c></r>`,
	}, got)
}

func TestExecuteXMLBodyKeepsKVReplacementStartingWithDecodedValue(t *testing.T) {
	const (
		target = "http://127.0.0.1/xml"
		body   = `<r><a>&lt;b/&gt;</a><b>1</b></r>`
	)
	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a~#text", Value: `<b/><z/>`}, bodyComponent))
	require.Equal(t, []string{`<r><a><b/><z/></a><b>1</b></r>`}, got)

	got = nil
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a~#text", Value: "a & b"}, bodyComponent))
	require.Equal(t, []string{`<r><a>a &amp; b</a><b>1</b></r>`}, got)
}

func TestExecuteXMLBodyMixedContentKeepsStringValue(t *testing.T) {
	const target = "https://example.com/xml"
	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(`<r><a><b>x</b>after</a></r>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	rule := &Rule{
		Part:        component.RequestBodyComponent,
		Type:        "postfix",
		Mode:        "single",
		Keys:        []string{"r~a~#text"},
		ValuesRegex: []string{"^after$"},
		Fuzz:        SliceOrMapSlice{Value: []string{"P"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	require.NoError(t, rule.executePartComponentOnValues(input, "P", "P", bodyComponent))
	require.Equal(t, []string{`<r><a><b>x</b>afterP</a></r>`}, got)
}

func TestExecuteXMLBodyRestoresRepeatedMixedContentElement(t *testing.T) {
	const target = "https://example.com/xml"
	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(`<r><a><b>x</b>one</a><a><b>y</b>two</a><c>1</c></r>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Keys: []string{"r~a", "r~c~#text"},
		Fuzz: SliceOrMapSlice{Value: []string{"'"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	err = rule.executePartComponentOnValues(input, "'", "'", &orderedBodyComponent{
		Body: bodyComponent,
		keys: []string{"r~a", "r~c~#text"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		`<r><a><b>x</b>one</a><a><b>y</b>'</a><c>1</c></r>`,
		`<r><a><b>x</b>one</a><a><b>y</b>two</a><c>'</c></r>`,
	}, got)
}

func TestExecuteXMLBodyRestoresRepeatedMarkupTextEscaped(t *testing.T) {
	const target = "https://example.com/xml"
	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(`<r><a>1</a><a>&lt;b/&gt;</a><c>2</c></r>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Keys: []string{"r~a", "r~c~#text"},
		Fuzz: SliceOrMapSlice{Value: []string{"'"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	var got []string
	input := &ExecuteRuleInput{
		Input: contextargs.NewWithInput(context.Background(), target),
		Callback: func(gr GeneratedRequest) bool {
			data, err := io.ReadAll(gr.Request.Body)
			require.NoError(t, err)
			got = append(got, string(data))
			return true
		},
	}
	err = rule.executePartComponentOnValues(input, "'", "'", &orderedBodyComponent{
		Body: bodyComponent,
		keys: []string{"r~a", "r~c~#text"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		`<r><a>1</a><a>'</a><c>2</c></r>`,
		`<r><a>1</a><a>&lt;b/&gt;</a><c>'</c></r>`,
	}, got)
}

func TestBodyXMLRepeatedElementPreservesDecodedPrefixBeforeMarkup(t *testing.T) {
	const target = "https://example.com/xml"
	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(`<r><a>1</a><a>x &amp; y</a><c>2</c></r>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	require.NoError(t, bodyComponent.SetValue("r~a", "x & y<z/>"))
	rebuilt, err := bodyComponent.Rebuild()
	require.NoError(t, err)
	data, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `<r><a>1</a><a>x &amp; y<z/></a><c>2</c></r>`, string(data))
}
