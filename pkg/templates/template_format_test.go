package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/stretchr/testify/require"
)

func TestDetectTemplateFormat(t *testing.T) {
	tests := []struct {
		name string
		data string
		want config.TemplateFormat
	}{
		{name: "json object", data: `{"id": "x", "info": {}}`, want: config.JSON},
		{name: "json with leading whitespace", data: "\n\t  {\"id\": \"x\"}", want: config.JSON},
		{name: "json with byte order mark", data: "\xef\xbb\xbf{\"id\": \"x\"}", want: config.JSON},
		{name: "yaml block", data: "id: x\ninfo:\n  name: n\n", want: config.YAML},
		{name: "yaml flow mapping", data: `{id: x, info: {name: n}}`, want: config.YAML},
		{name: "empty data", data: "", want: config.YAML},
		{name: "json array is not a template", data: `[{"id": "x"}]`, want: config.YAML},
		// The first value decides: a second document stays with the JSON
		// decoder so it rejects the trailing data instead of dropping it.
		{name: "trailing json document", data: `{"id": "x"}{"id": "y"}`, want: config.JSON},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, detectTemplateFormat([]byte(test.data)))
		})
	}
}
