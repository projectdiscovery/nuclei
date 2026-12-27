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

// The jsonl path encodes a result once: it fills its own buffer from the
// event's fields, where MarshalJSON would convert the metadata a second time
// and encode the whole event into a buffer the encoder copies again. With a
// fresh event per call dev's double encode costs 34 allocations and 5198 bytes
// per result; encoding once costs 23 and 2845.
func TestFormatJSONEncodesTheEventOnce(t *testing.T) {
	writer, err := NewWriter(WithJson(true, true), WithWriter(discardWriteCloser{io.Discard}))
	require.NoError(t, err)
	defer writer.Close()

	newEvent := func() *ResultEvent {
		return &ResultEvent{
			TemplateID: "template-id",
			Type:       "http",
			Host:       "https://example.com",
			Response:   "HTTP/1.1 200 OK\r\n\r\nbody",
			Metadata:   map[string]interface{}{"product": "nginx", "count": 3, "nested": map[string]interface{}{"a": 1}},
		}
	}

	var formatErr error
	allocs := testing.AllocsPerRun(300, func() {
		_, formatErr = writer.formatJSON(newEvent())
	})
	require.NoError(t, formatErr)
	require.Less(t, allocs, 30.0, "the jsonl path allocates per encode twice when it goes through MarshalJSON")

	bench := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := writer.formatJSON(newEvent()); err != nil {
				b.Fatal(err)
			}
		}
	})
	require.Less(t, bench.AllocedBytesPerOp(), int64(4000), "the jsonl path copies the encoded event when it goes through MarshalJSON")
}
