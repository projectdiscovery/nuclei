package fuzz

import (
	"context"
	"encoding/xml"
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
		// An element whose only content was a namespace declaration is empty,
		// so a rule that adds to its content adds to nothing, not to a map.
		{name: "prefix declaration-only element", body: `<r><a xmlns="urn:x"/><b>1</b></r>`, ruleType: "prefix", payload: "p", expected: `<r><a xmlns="urn:x">p</a><b>1</b></r>`},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			rule := &Rule{
				Part:         component.RequestBodyComponent,
				Type:         item.ruleType,
				Mode:         "single",
				Keys:         []string{"r~a"},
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
		Keys: []string{"r~a", "r~c"},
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
		keys: []string{"r~a", "r~c"},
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
		keys: []string{"r~a", "r~c"},
	}
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a", Value: "'"}, ordered))
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~c", Value: `"`}, ordered))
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
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a", Value: `<b/><z/>`}, bodyComponent))
	require.Equal(t, []string{`<r><a><b/><z/></a><b>1</b></r>`}, got)

	got = nil
	require.NoError(t, rule.executePartComponentOnKV(input, ValueOrKeyValue{Key: "r~a", Value: "a & b"}, bodyComponent))
	require.Equal(t, []string{`<r><a>a &amp; b</a><b>1</b></r>`}, got)
}

// A plain payload written by a rule into a single-quoted attribute is escaped
// for the quote, so an apostrophe cannot end the attribute.
func TestExecuteXMLBodyEscapesSingleQuotedAttributePayload(t *testing.T) {
	const (
		target = "http://127.0.0.1/xml"
		body   = `<r id='old'>1</r>`
	)
	for _, tc := range []struct {
		payload, expected string
	}{
		{"O'Reilly", `<r id='O&#39;Reilly'>1</r>`},
		{"' OR 1=1--", `<r id='&#39; OR 1=1--'>1</r>`},
		{`'/><probe/><r id='`, `<r id=''/><probe/><r id=''>1</r>`},
	} {
		rule := &Rule{
			Part: component.RequestBodyComponent,
			Type: "replace",
			Mode: "single",
			Keys: []string{"r~-id"},
			Fuzz: SliceOrMapSlice{Value: []string{tc.payload}},
		}
		require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
			Variables:  newFuzzTestVariables(),
			Options:    &types.Options{},
			Interactsh: &interactsh.Client{},
		}))

		req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(body))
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
		require.Equal(t, []string{tc.expected}, got)
		require.NoError(t, xml.Unmarshal([]byte(got[0]), new(interface{})), "encoded document is not well formed: %s", got[0])
	}
}

// A SOAP body fuzzed through a rule reaches the target as the envelope it was,
// with the payload in the parameter under test and nothing else changed.
func TestExecuteXMLBodyKeepsSOAPEnvelope(t *testing.T) {
	const (
		target = "http://127.0.0.1/Svc.svc"
		body   = `<?xml version="1.0" encoding="utf-8"?>` +
			`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
			`<soap:Header><Auth><Token>abc</Token></Auth></soap:Header>` +
			`<soap:Body><Add xmlns="http://tempuri.org/"><intA>1</intA><intB>2</intB></Add></soap:Body>` +
			`</soap:Envelope>`
	)

	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Keys: []string{"Envelope~Body~Add~intA"},
		Fuzz: SliceOrMapSlice{Value: []string{"7"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:  newFuzzTestVariables(),
		Options:    &types.Options{},
		Interactsh: &interactsh.Client{},
	}))

	req, err := retryablehttp.NewRequest(http.MethodPost, target, strings.NewReader(body))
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

	want := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<soap:Header><Auth><Token>abc</Token></Auth></soap:Header>` +
		`<soap:Body><Add xmlns="http://tempuri.org/"><intA>7</intA><intB>2</intB></Add></soap:Body>` +
		`</soap:Envelope>`
	require.Equal(t, []string{want}, got)
}
