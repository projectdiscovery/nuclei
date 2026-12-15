package output

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// The writer encodes the fields of a result event directly, while every caller
// that encodes a result event itself goes through MarshalJSON. Both must
// produce the same JSON for the events the writer sees, including metadata
// decoded from template yaml, which holds maps with non-string keys.
func TestFormatJSONMatchesMarshalJSON(t *testing.T) {
	cases := []struct {
		name     string
		metadata map[string]interface{}
	}{
		{"no metadata", nil},
		{"string keys", map[string]interface{}{"product": "nginx", "count": 3}},
		{"interface keys", map[string]interface{}{
			"nested": map[interface{}]interface{}{
				1:   "one",
				"b": []interface{}{map[interface{}]interface{}{true: "c"}},
			},
			"list": []interface{}{"a", map[interface{}]interface{}{"k": "v"}},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			writer, err := NewWriter(WithJson(true, true), WithWriter(discardWriteCloser{io.Discard}))
			require.NoError(t, err)
			defer writer.Close()

			event := &ResultEvent{
				TemplateID: "template-id",
				Type:       "http",
				Host:       "https://example.com",
				Response:   "HTTP/1.1 200 OK\r\n\r\nbody",
				Metadata:   c.metadata,
			}
			got, err := writer.formatJSON(event)
			require.NoError(t, err)

			// MarshalJSON converts the metadata of the same event, which the
			// writer has already normalized, so the two encodes must agree.
			want, err := json.Marshal(event)
			require.NoError(t, err)

			var gotFields, wantFields map[string]interface{}
			require.NoError(t, json.Unmarshal(got, &gotFields))
			require.NoError(t, json.Unmarshal(want, &wantFields))
			require.Equal(t, wantFields, gotFields)
		})
	}
}
