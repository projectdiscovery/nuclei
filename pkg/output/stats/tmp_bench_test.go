package stats

import (
	"strings"
	"testing"
)

func BenchmarkTrackWAFDetected(b *testing.B) {
	for _, size := range []int{1024, 64 << 10} {
		body := strings.Repeat("<html><body>hello world</body></html>", size/37+1)
		name := "1KB"
		if size > 1024 {
			name = "64KB"
		}
		b.Run(name, func(b *testing.B) {
			tracker := NewTracker()
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tracker.TrackWAFDetected(body)
			}
		})
	}
}
