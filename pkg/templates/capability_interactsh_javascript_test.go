package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/stretchr/testify/require"
)

// TestRequiresInteractshFromJavascript covers the javascript branch on its own:
// the loader harness cannot load a javascript template, so the template is
// built here. An argument is rendered by the runtime only when it carries a
// brace, so an encoded marker is used as written and asks for nothing.
func TestRequiresInteractshFromJavascript(t *testing.T) {
	testCases := []struct {
		name     string
		request  *javascript.Request
		required bool
	}{
		{
			name:     "braced marker in an argument",
			request:  &javascript.Request{Args: map[string]interface{}{"url": "{{interactsh-url}}/probe"}},
			required: true,
		},
		{
			name:     "encoded marker in an argument",
			request:  &javascript.Request{Args: map[string]interface{}{"url": "%7B%7Binteractsh-url%7D%7D"}},
			required: false,
		},
		{
			name:     "marker in a payload",
			request:  &javascript.Request{Payloads: map[string]interface{}{"host": []string{"{{interactsh-url}}"}}},
			required: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			template := &Template{RequestsJavascript: []*javascript.Request{testCase.request}}
			require.Equal(t, testCase.required, template.requiresInteractsh(nil))
		})
	}
}
