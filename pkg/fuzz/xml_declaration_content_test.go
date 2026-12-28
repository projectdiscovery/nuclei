package fuzz

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// An element that carries only a namespace declaration is not a container: what
// it holds is a comment, whitespace or nothing at all. Fuzzing a sibling used to
// write its empty value over that content, so every request dropped the comment
// and the element arrived as an empty pair of tags.
func TestXMLBodyKeepsDeclarationOnlyElementContent(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "comment", body: `<r><a xmlns="urn:x"><!-- keep --></a><b>1</b></r>`, want: `<r><a xmlns="urn:x"><!-- keep --></a><b>1z</b></r>`},
		{name: "whitespace", body: `<r><a xmlns="urn:x">   </a><b>1</b></r>`, want: `<r><a xmlns="urn:x">   </a><b>1z</b></r>`},
		{name: "self-closing", body: `<r><a xmlns="urn:x"/><b>1</b></r>`, want: `<r><a xmlns="urn:x"/><b>1z</b></r>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := retryablehttp.NewRequest(http.MethodPost, "http://127.0.0.1/xml", strings.NewReader(tt.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/xml")

			bodyComponent := component.NewBody()
			parsed, err := bodyComponent.Parse(req)
			require.NoError(t, err)
			require.True(t, parsed)

			require.NoError(t, bodyComponent.SetValue("r~b", "1z"))
			rebuilt, err := bodyComponent.Rebuild()
			require.NoError(t, err)
			raw, err := io.ReadAll(rebuilt.Body)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(raw), "the declaration-only element kept its own content")
		})
	}
}
