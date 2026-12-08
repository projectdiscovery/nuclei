package list

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

func TestNormalizeTargetURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"http://example.test", "http://example.test"},
		{"HTTP://example.test", "http://example.test"},
		{"HtTpS://example.test:8443/a", "https://example.test:8443/a"},
		{"https://example.test#frag", "https://example.test"},
		{"https://example.test/app#/login", "https://example.test/app"},
		{"https://example.test/a?b=c#frag", "https://example.test/a?b=c"},
		{"WSS://example.test/socket#x", "wss://example.test/socket"},
		// the path and query keep their case
		{"HTTP://Example.Test/Path?Q=V", "http://Example.Test/Path?Q=V"},
		// only http(s) and ws(s) lose a fragment
		{"FILE:///tmp/a#b", "file:///tmp/a#b"},
		{"ssh://example.test#x", "ssh://example.test#x"},
		// not scheme://... inputs are untouched
		{"example.test", "example.test"},
		{"example.test:8080/a#b", "example.test:8080/a#b"},
		{"/tmp/dir#1/file", "/tmp/dir#1/file"},
		{"C:\\dir#1\\file", "C:\\dir#1\\file"},
		{"1http://example.test#x", "1http://example.test#x"},
		{"://example.test#x", "://example.test#x"},
		{"a b://example.test#x", "a b://example.test#x"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, normalizeTargetURL(tt.in))
		})
	}
}

// A target with an upper-case scheme or a fragment must reach the protocols in
// a form they can use, and must not be a second copy of the same target.
func TestSetNormalizesTargetURL(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{hostMap: hm, ipOptions: &ipOptions{IPV4: true}, profiles: targetprofile.NewRegistry(t.TempDir())}
	defer input.Close()

	lines := strings.Join([]string{
		"HTTP://127.0.0.1:8080",
		"http://127.0.0.1:8081/#frag",
		"http://127.0.0.1:8081/",
		"https://127.0.0.1:8082/app#/login",
	}, "\n")
	require.NoError(t, input.scanInputFromReader("", strings.NewReader(lines)))

	var got []string
	input.Iterate(func(m *contextargs.MetaInput) bool {
		got = append(got, m.Input)
		return true
	})
	require.ElementsMatch(t, []string{
		"http://127.0.0.1:8080",
		"http://127.0.0.1:8081/",
		"https://127.0.0.1:8082/app",
	}, got)
}
