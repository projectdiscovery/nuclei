package http

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Custom headers are resolved for every generated request, and each header
// resolved the same values separately.
func BenchmarkSetCustomHeaders(b *testing.B) {
	headers := map[string]string{}
	for i := 0; i < 10; i++ {
		headers[fmt.Sprintf("X-Header-%d", i)] = fmt.Sprintf("value-%d-{{Host}}", i)
	}
	options := testutils.DefaultOptions
	testutils.Init(options)
	request := &Request{
		customHeaders: headers,
		options:       testutils.NewMockExecuterOptions(options, nil),
	}

	dynamicValues := map[string]interface{}{}
	for i := 0; i < 50; i++ {
		dynamicValues[fmt.Sprintf("var-%d", i)] = fmt.Sprintf("value-%d", i)
	}
	meta := map[string]interface{}{"Host": "example.com", "Port": "443"}

	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		b.Fatal(err)
	}
	generated := &generatedRequest{request: req, dynamicValues: dynamicValues, meta: meta}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		request.setCustomHeaders(generated)
	}
}
