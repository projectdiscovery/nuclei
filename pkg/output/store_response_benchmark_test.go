package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// BenchmarkStoreResponses measures the -sresp writer and its final close. A
// fresh directory per batch keeps repeated runs from measuring growing files.
func BenchmarkStoreResponses(b *testing.B) {
	const responses = 256 // more distinct destinations than the store can keep open
	const workers = 4
	urls := make([]string, responses)
	for i := range urls {
		urls[i] = fmt.Sprintf("http://localhost/resource/%d", i)
	}
	data := strings.Repeat("x", 4096)
	root := b.TempDir()
	b.SetBytes(responses * int64(len(data)))
	b.ResetTimer()
	b.StopTimer()

	for i := 0; i < b.N; i++ {
		dir := filepath.Join(root, "responses")
		writer, err := NewStandardWriter(&types.Options{StoreResponse: true, StoreResponseDir: dir})
		if err != nil {
			b.Fatal(err)
		}

		b.StartTimer()
		var wg sync.WaitGroup
		for worker := range workers {
			wg.Go(func() {
				for j := worker; j < len(urls); j += workers {
					writer.WriteStoreDebugData(urls[j], "benchmark", "http", data)
				}
			})
		}
		wg.Wait()
		writer.Close()
		b.StopTimer()

		files, err := os.ReadDir(filepath.Join(dir, "http"))
		if err != nil {
			b.Fatal(err)
		}
		if len(files) != responses {
			b.Fatalf("wrote %d response files, want %d", len(files), responses)
		}
		if err := os.RemoveAll(dir); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(responses, "responses/op")
}
