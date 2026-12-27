package expressions

import (
	"math/rand"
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

func TestFindVariableMatchesQuoteHeavyTargetTextStaysCheap(t *testing.T) {
	in := strings.Repeat(strings.Repeat("{{'}", 127)+"}}", 64)
	allocs := testing.AllocsPerRun(1, func() {
		_ = findVariableMatches(in)
	})
	require.Less(t, allocs, 5000.0, "a brace outside a string cannot parse, so the scan stops without parsing later closers")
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

// TestFindVariableMatchesDoesNotRescanWithoutCloser covers target text holding
// many unmatched openers: with no closing pair in the window, each marker can
// reuse the search of the one before it instead of scanning its own window.
// The two sizes are timed on the same machine and compared with each other, so a
// loaded runner moves both: four times the text costs about four times the work
// when the search is reused and sixteen times when every marker rescans its own
// window. An absolute budget measured 670ms and 807ms on a shared runner for
// work that takes 44ms and 83ms here, which says nothing about the scan.
func TestFindVariableMatchesDoesNotRescanWithoutCloser(t *testing.T) {
	scan := func(in string) time.Duration {
		best := time.Duration(1<<62 - 1)
		for range 3 {
			start := time.Now()
			require.Empty(t, findVariableMatches(in))
			if elapsed := time.Since(start); elapsed < best {
				best = elapsed
			}
		}

		return best
	}

	for _, unit := range []string{`{{"`, "{{"} {
		small := scan(strings.Repeat(unit, 64*1024))
		large := scan(strings.Repeat(unit, 256*1024))
		require.Less(t, large, 8*small+50*time.Millisecond, "unit %q: %v for 64Ki, %v for 256Ki", unit, small, large)
	}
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

// findVariableMatchesNoMemo is findVariableMatches with a fresh memo for every
// scan, so no scan can stop early on the state of a previous one.
func findVariableMatchesNoMemo(data string) [][]string {
	var matches [][]string
	for i := 0; i < len(data); {
		a, ea := brace(data, i, true)
		b, eb := 0, false
		if a > 0 {
			b, eb = brace(data, i+a, true)
		}
		rawOpen := !ea && !eb
		if a == 0 || b == 0 {
			i++
			continue
		}
		nameStart := i + a + b
		var name string
		var end int
		var ok bool
		for _, attempt := range [][2]bool{{true, rawOpen}, {false, rawOpen}, {true, false}, {false, false}} {
			if name, end, ok = scanMarker(data, nameStart, attempt[0], attempt[1], &scanMemo{}); ok {
				break
			}
		}
		searched := true
		if !ok || !isScanExpression(name) {
			longer, longerEnd, found, reached := scanToParsingCloser(data, nameStart, end, ok, &scanMemo{})
			if found {
				name, end, ok = longer, longerEnd, true
			}
			searched = reached
		}
		if !ok && searched {
			if plainName, plainEnd, found := scanPlainName(data, nameStart); found {
				name, end, ok = plainName, plainEnd, true
			}
		}
		if !ok {
			i++
			continue
		}
		for end < len(data) && strings.IndexByte(`"')}`, data[end]) >= 0 {
			end++
		}
		matches = append(matches, []string{data[i:end], name})
		i = end
	}
	return matches
}

func TestFindVariableMatchesMemoMatchesMemoFree(t *testing.T) {
	pieces := []string{"{", "}", "{{", "}}", "%7b", "%7B", "%7d", "%7D", "%7b%7b", "%7d%7d", `"`, "'", `\`, "a", "b", "(", ")", "/", "&", "="}
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 200000; n++ {
		var sb strings.Builder
		for k := rng.Intn(24); k >= 0; k-- {
			sb.WriteString(pieces[rng.Intn(len(pieces))])
		}
		in := sb.String()
		require.Equal(t, findVariableMatchesNoMemo(in), findVariableMatches(in), "%q", in)
	}
}

// TestScanMarkerWithABracketEscapedName covers a govaluate escaped name that
// holds a brace: the brace does not end the expression, so the whole marker is
// read and its dependency recorded.
func TestScanMarkerWithABracketEscapedName(t *testing.T) {
	in := `{{concat('x', [foo}bar], '}}')}}`
	m := findVariableMatches(in)
	require.Len(t, m, 1)
	require.Contains(t, m[0][1], "[foo}bar]")
}
