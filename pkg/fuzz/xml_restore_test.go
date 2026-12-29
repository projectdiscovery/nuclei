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
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A repeated element with children is one fuzz point, and in single mode the
// item the payload replaced is put back before the next key is fuzzed. Putting
// it back through its string form wrote "map[id:2]" into the element, so every
// key fuzzed afterwards on the same component was sent with that element
// corrupted, and the child paths missing from it also forced the document to be
// rebuilt without its prefixes.
func TestSingleModeRestoresRepeatedStructuredElement(t *testing.T) {
	const body = `<s:Envelope xmlns:s="urn:s"><s:Body><Item><id>1</id></Item><Item><id>2</id></Item><q>a</q></s:Body></s:Envelope>`

	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"7"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{Options: &types.Options{}}))

	req, err := retryablehttp.NewRequest("POST", "http://127.0.0.1/x", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	var sent []string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), "http://127.0.0.1/x"),
		BaseRequest: req,
		Values:      map[string]any{},
		Callback: func(gr GeneratedRequest) bool {
			raw, readErr := io.ReadAll(gr.Request.Body)
			require.NoError(t, readErr)
			sent = append(sent, string(raw))
			return true
		},
	})
	require.NoError(t, err)
	require.NotEmpty(t, sent)

	for _, raw := range sent {
		require.NotContains(t, raw, "map[", "a repeated element was restored as its string form")
		require.Contains(t, raw, "<s:Envelope", "the envelope lost its prefix")
		if strings.Contains(raw, "<q>7</q>") {
			require.Contains(t, raw, "<Item><id>2</id></Item>", "a later key was sent with the repeated element corrupted")
		}
	}
}

// TestRestoreComponentValuePutsARepeatedElementBack drives the restore itself.
// A run-level test cannot: the fuzz order comes from a Go map, so about half the
// runs reach a later key first and never send a request that follows the restore,
// and the old map[id:2] restore passed those runs. Here the element is set to the
// payload and the value Iterate yielded for it is put back, so the rebuilt body
// has to be the original one.
func TestRestoreComponentValuePutsARepeatedElementBack(t *testing.T) {
	const body = `<s:Envelope xmlns:s="urn:s"><s:Body><Item><id>1</id></Item><Item><id>2</id></Item><q>a</q></s:Body></s:Envelope>`

	req, err := retryablehttp.NewRequest(http.MethodPost, "http://127.0.0.1/xml", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := component.NewBody()
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var (
		itemKey   string
		itemValue interface{}
	)
	require.NoError(t, bodyComponent.Iterate(func(key string, value interface{}) error {
		if _, ok := value.([]interface{}); ok {
			itemKey, itemValue = key, value
		}
		return nil
	}))
	require.NotEmpty(t, itemKey, "the repeated element is iterated")
	require.NotNil(t, itemValue, "the repeated element is iterated with its decoded value")

	require.NoError(t, bodyComponent.SetValue(itemKey, "7"))
	require.NoError(t, restoreComponentValue(bodyComponent, itemKey, itemValue, "7"))

	rebuilt, err := bodyComponent.Rebuild()
	require.NoError(t, err)
	raw, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, body, string(raw), "the restore put the repeated element back as it was parsed")
}
