package templates

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A JSON template needs the same id, name and author as a YAML one.
func TestJSONTemplateRequiredInfo(t *testing.T) {
	cases := map[string]string{
		`{"id":"bad id!","info":{"name":"n","author":"a","severity":"info"}}`: "template id must match",
		`{"info":{"name":"n","author":"a","severity":"info"}}`:                "template id must match",
		`{"id":"ok","info":{"author":"a","severity":"info"}}`:                 "no template name",
		`{"id":"ok","info":{"name":"n","severity":"info"}}`:                   "no template author",
	}
	for data, want := range cases {
		var lax Template
		require.ErrorContains(t, lax.UnmarshalJSON([]byte(data)), want, data)

		strict := &Template{}
		require.ErrorContains(t, strict.unmarshalJSONStrict([]byte(data)), want, data)
	}

	var ok Template
	require.NoError(t, ok.UnmarshalJSON([]byte(`{"id":"ok-1","info":{"name":"n","author":"a","severity":"info"}}`)))
}
