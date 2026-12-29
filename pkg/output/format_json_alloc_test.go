//go:build !race

package output

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// The jsonl path encodes a result once: it fills its own buffer from the
// event's fields, where MarshalJSON would convert the metadata a second time
// and encode the whole event into a buffer the encoder copies again. With a
// fresh event per call, going through MarshalJSON costs 34 allocations and
// 5198 bytes per result; encoding once costs 23 and 2845.
//
// Race builds are excluded: -race adds its own allocations to every call, so
// the limits below only describe a normal build.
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
