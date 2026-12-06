package expressions

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestScanMarkerEscapedQuotes(t *testing.T) {
	in := `%7B%7Bmd5("a\"b")%7D%7D/%7B%7Bmd5("c\"d")%7D%7D`
	require.NoError(t, ContainsUnresolvedVariables(in))
	m := findVariableMatches(in)
	require.Len(t, m, 2)
	require.Equal(t, `md5("a\"b")`, m[0][1])
	require.Equal(t, `md5("c\"d")`, m[1][1])
}

func TestFindVariableMatchesLinearOnUnmatchedOpeners(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("{", 32*1024),
		strings.Repeat("{{", 16*1024),
		strings.Repeat("%7B", 10*1024),
		strings.Repeat(`{"`, 16*1024),
		strings.Repeat(`{{"%7d`, 5*1024),
	} {
		start := time.Now()
		_ = findVariableMatches(in)
		require.Less(t, time.Since(start), 2*time.Second)
	}
	// A valid marker after a long run of unmatched openers is still found,
	// after a lone } ends the unmatched run.
	m := findVariableMatches(strings.Repeat("{", 8*1024) + "}{{a}}")
	require.NotEmpty(t, m)
	require.Equal(t, "a", m[len(m)-1][1])
}

func TestFindVariableMatchesMemoryFollowsScannedText(t *testing.T) {
	for _, tail := range []string{"{{x", "{{a}}"} {
		in := strings.Repeat("a", 4<<20) + tail
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_ = findVariableMatches(in)
		runtime.ReadMemStats(&after)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "tail %q", tail)
	}
}

// A long marker that never closes is read once per mode, so the memo has to
// stay compact there too.
func TestFindVariableMatchesMemoryOnLongUnclosedMarker(t *testing.T) {
	for _, in := range []string{
		"{{" + strings.Repeat("a", 4<<20),
		"{{" + strings.Repeat("a", 4<<20) + "}",
		`{{"` + strings.Repeat("a", 4<<20),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		require.Empty(t, findVariableMatches(in))
		runtime.ReadMemStats(&after)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(32<<20))
	}
}
