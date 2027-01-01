package responsehighlighter

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/stretchr/testify/require"
)

const input = "abcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmnabcdefghijklmn"

func TestHexDumpHighlighting(t *testing.T) {
	highlightedHexDumpResponse :=
		"00000000  61 62 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e 61 62  |abc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmnab|\n" +
			"00000010  63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m  6b 6c 6d 6e 61 62 63 \x1b[32m64\x1b[0m  |c\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmnabc\x1b[32md\x1b[0m|\n" +
			"00000020  \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c  6d 6e 61 62 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m  |\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmnabc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m|\n" +
			"00000030  \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e  61 62 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  |\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmnabc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m|\n" +
			"00000040  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e 61 62  63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m  |\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmnabc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0m|\n" +
			"00000050  6b 6c 6d 6e 61 62 63 \x1b[32m64\x1b[0m  \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c  |klmnabc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mkl|\n" +
			"00000060  6d 6e 61 62 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m  \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e  |mnabc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn|\n" +
			"00000070  61 62 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e        |abc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn|\n"

	t.Run("Test highlighting when the snippet is wrapped", func(t *testing.T) {
		result, err := toHighLightedHexDump(hex.Dump([]byte(input)), []string{"defghij"})
		require.Nil(t, err)
		require.Equal(t, highlightedHexDumpResponse, result.String())
	})

	t.Run("Test highlight when the snippet contains separator character", func(t *testing.T) {
		value := "asdfasdfasda|basdfadsdfs|"
		result, err := toHighLightedHexDump(hex.Dump([]byte(value)), []string{"a|b"})

		expected :=
			"00000000  61 73 64 66 61 73 64 66  61 73 64 \x1b[32m61\x1b[0m \x1b[32m7c\x1b[0m \x1b[32m62\x1b[0m 61 73  |asdfasdfasd\x1b[32ma\x1b[0m\x1b[32m|\x1b[0m\x1b[32mb\x1b[0mas|\n" +
				"00000010  64 66 61 64 73 64 66 73  7c                       |dfadsdfs||\n"

		require.Nil(t, err)
		require.Equal(t, expected, result.String())
	})
}

func TestHighlight(t *testing.T) {
	const multiSnippetHighlightHexDumpResponse = "00000000  \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m  |\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m|\n" +
		"00000010  63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m  6b 6c 6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m  |c\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m|\n" +
		"00000020  \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c  6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m  |\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m|\n" +
		"00000030  \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e  \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  |\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m|\n" +
		"00000040  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m  63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m  |\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0m|\n" +
		"00000050  6b 6c 6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m  \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c  |klmn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mkl|\n" +
		"00000060  6d 6e \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m  \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e  |mn\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn|\n" +
		"00000070  \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m 63 \x1b[32m64\x1b[0m \x1b[32m65\x1b[0m \x1b[32m66\x1b[0m \x1b[32m67\x1b[0m \x1b[32m68\x1b[0m  \x1b[32m69\x1b[0m \x1b[32m6a\x1b[0m 6b 6c 6d 6e        |\x1b[32ma\x1b[0m\x1b[32mb\x1b[0mc\x1b[32md\x1b[0m\x1b[32me\x1b[0m\x1b[32mf\x1b[0m\x1b[32mg\x1b[0m\x1b[32mh\x1b[0m\x1b[32mi\x1b[0m\x1b[32mj\x1b[0mklmn|\n"

	matches := map[string][]string{
		"first":  {"defghij"},
		"second": {"ab"},
	}
	operatorResult := operators.Result{Matches: matches}

	t.Run("Test highlighting when the snippet is wrapped", func(t *testing.T) {
		result := Highlight(&operatorResult, hex.Dump([]byte(input)), false, true)
		require.Equal(t, multiSnippetHighlightHexDumpResponse, result)
	})

	t.Run("Test highlighting without hexdump", func(t *testing.T) {
		result := Highlight(&operatorResult, input, false, false)
		// One colour span per match, and the longest match at each position:
		// "ab" and "defghij" in every line, with nothing re-coloured.
		expected := "\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn" +
			"\x1b[32mab\x1b[0mc\x1b[32mdefghij\x1b[0mklmn"
		print(result)
		require.Equal(t, expected, result)
	})

	t.Run("Test the response is not modified if noColor is true", func(t *testing.T) {
		result := Highlight(&operatorResult, input, true, false)
		require.Equal(t, input, result)
	})

	t.Run("Test the response is not modified if noColor is true", func(t *testing.T) {
		result := Highlight(&operatorResult, hex.Dump([]byte(input)), true, true)
		require.Equal(t, hex.Dump([]byte(input)), result)
	})
}

func TestMultiSubstringMatchHighlight(t *testing.T) {
	const input = `
start ValueToMatch end
start ValueToMatch-1.2.3 end
start ValueToMatch-2.1 end 
`
	matches := map[string][]string{
		"first":  {"ValueToMatch"},
		"second": {"ValueToMatch-1.2.3"},
		"third":  {"ValueToMatch-2.1"},
	}
	operatorResult := operators.Result{Matches: matches}

	// The longest match wins at each position, so "ValueToMatch-1.2.3" is one
	// span rather than the shorter "ValueToMatch" coloured inside it.
	expected :=
		"\nstart \x1b[32mValueToMatch\x1b[0m end\n" +
			"start \x1b[32mValueToMatch-1.2.3\x1b[0m end\n" +
			"start \x1b[32mValueToMatch-2.1\x1b[0m end \n"
	result := Highlight(&operatorResult, input, false, false)
	require.Equal(t, expected, result)
}

func TestHexDumpHighlightDoesNotExplode(t *testing.T) {
	// Two binary matchers of different lengths,
	// both consisting entirely of non-printable bytes
	op := &operators.Result{
		Matches: map[string][]string{
			"long":  {"\x05\x00\x00\x01"},
			"short": {"\x05\x00"},
		},
	}
	response := []byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	dump := hex.Dump(response)

	done := make(chan int, 1)
	go func() { done <- len(Highlight(op, dump, false, true)) }()
	select {
	case n := <-done:
		// Sanity: output should stay within a few KB for a single-row
		// hex dump; before the fix it grew past 1 GB in <100 ms.
		if n > 10_000 {
			t.Fatalf("Highlight output suspiciously large: %d bytes", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Highlight hung — exponential ReplaceAll regression")
	}
}

// A match that appears inside an ANSI escape sequence must not be coloured:
// replacing one match at a time rewrote the codes of an earlier match, so a
// match of "m" split every "\x1b[32m" in the output and the terminal printed
// the remains of them.
func TestHighlightDoesNotColourInsideItsOwnEscapeCodes(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"word": {"abc", "m", "0"}}}
	got := Highlight(op, "abc", false, false)

	require.Equal(t, "\x1b[32mabc\x1b[0m", got)
	require.Equal(t, "abc", stripANSI(got))
}

// The longest match wins at a position, so a short match inside a longer one
// is not coloured twice.
func TestHighlightPrefersTheLongestMatch(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"long": {"abcdef"}, "short": {"abc"}}}
	require.Equal(t, "\x1b[32mabcdef\x1b[0m", Highlight(op, "abcdef", false, false))
}

// Every occurrence is coloured, not only the first, and occurrences that
// overlap are coloured once as one run.
func TestHighlightColoursEveryOccurrence(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"word": {"aa"}}}
	require.Equal(t, "\x1b[32maaaa\x1b[0m", Highlight(op, "aaaa", false, false))
}

// Overlapping matches colour their union, on both paths: every byte a match
// covers stays visible, and a run of matched bytes is coloured once.
func TestHighlightColoursTheUnionOfOverlappingMatches(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"long": {"bcd"}, "short": {"ab"}}}
	const body = "abcd"

	require.Equal(t, "\x1b[32mabcd\x1b[0m", Highlight(op, body, false, false))

	dump := hex.Dump([]byte(body))
	got := Highlight(op, dump, false, true)
	require.Equal(t, dump, stripEscapeSequences(got), "the dump's own text survives")
	require.Contains(t, got, "\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m\x1b[32mc\x1b[0m\x1b[32md\x1b[0m", "all four bytes are coloured in the ASCII column")
}

// An empty match is dropped rather than matching at every position.
func TestHighlightIgnoresEmptyMatches(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"word": {"", "ab"}}}
	require.Equal(t, "x\x1b[32mab\x1b[0m", Highlight(op, "xab", false, false))
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiEscape.ReplaceAllString(s, "")
}

func BenchmarkHighlightASCII(b *testing.B) {
	body := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" +
		strings.Repeat("<div class=\"row\">some page text here</div>\n", 100) + "secret-token-abc123"
	op := &operators.Result{Matches: map[string][]string{"word": {"secret-token-abc123", "row", "page", "div"}}}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		_ = Highlight(op, body, false, false)
	}
}

// The realistic shape: a page and two matches, which is what a scan shows.
func BenchmarkHighlightASCIIFewMatches(b *testing.B) {
	body := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + strings.Repeat("<p>some page text</p>\n", 200)
	op := &operators.Result{Matches: map[string][]string{"word": {"secret-token-abc123"}}}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		_ = Highlight(op, body, false, false)
	}
}

// The hex-dump path had the same hazard: it re-parsed the dump once per match,
// so a match of "m" or "0" rewrote the colour codes the previous match had
// written. The dump's own text has to survive, and the ASCII column keeps its
// per-byte colouring.
func TestHexDumpHighlightDoesNotColourInsideItsOwnEscapeCodes(t *testing.T) {
	dump := hex.Dump([]byte("abcd"))
	op := &operators.Result{Matches: map[string][]string{"word": {"a", "m", "0"}}}
	got := Highlight(op, dump, false, true)

	require.Equal(t, dump, stripEscapeSequences(got), "the dump's own text survives the colouring")
	require.Contains(t, got, "\x1b[32ma\x1b[0m", "the matched byte in the ASCII column is still coloured")
}

// stripEscapeSequences walks the string instead of matching it with a regexp,
// so a code the highlighter mangled cannot hide behind a regexp that misses it.
func stripEscapeSequences(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j + 1
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// An occurrence that starts inside a longer match extends the run instead of
// being dropped: the search resumes one byte past each start, so the bytes the
// longer match did not cover join the union. Both paths agree.
func TestHighlightColoursTheSuffixAfterAnOverlap(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"long": {"XXXab"}, "short": {"abab"}}}
	const body = "XXXababab"

	require.Equal(t, "\x1b[32mXXXababab\x1b[0m", Highlight(op, body, false, false))

	dump := hex.Dump([]byte(body))
	got := Highlight(op, dump, false, true)
	require.Equal(t, dump, stripEscapeSequences(got), "the dump's own text survives")
	// The hex path colours byte by byte, in both columns, so the suffix shows
	// as four coloured bytes in the ASCII column and as the two coloured hex
	// values that end the row.
	require.Contains(t, got, "\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m", "the suffix after the overlap is coloured in the ASCII column")
	require.Contains(t, got, "\x1b[32m61\x1b[0m  \x1b[32m62\x1b[0m", "the suffix after the overlap is coloured in the hex column")
}

// A regex matcher with match-all or an AND condition returns every
// occurrence, so the same string arrives many times. Each string is searched
// once only: otherwise every copy finds every overlapping occurrence again and
// the work grows with the square of the response.
func TestHighlightSearchesARepeatedMatchOnce(t *testing.T) {
	op := &operators.Result{Matches: map[string][]string{"r": {"ab", "ab", "cd"}, "s": {"ab"}}}
	require.ElementsMatch(t, []string{"ab", "cd"}, getSortedMatches(op))

	body := strings.Repeat("0", 64*1024)
	repeated := make([]string, len(body)/32)
	for i := range repeated {
		repeated[i] = strings.Repeat("0", 32)
	}
	op = &operators.Result{Matches: map[string][]string{"r": repeated}}
	dump := hex.Dump([]byte(body[:2048]))

	type results struct{ plain, hexDump string }
	done := make(chan results, 1)
	go func() {
		done <- results{Highlight(op, body, false, false), Highlight(op, dump, false, true)}
	}()
	select {
	case got := <-done:
		require.Equal(t, addColor(body), got.plain)
		require.Equal(t, dump, stripEscapeSequences(got.hexDump))
	case <-time.After(60 * time.Second):
		t.Fatal("Highlight is quadratic in the copies of a repeated match")
	}
}

// Building the dump copied every row already written for each new row, so the
// memory it moved grew with the square of the body. The text has to stay the
// same and the buffer has to be allocated once, whatever the number of rows.
func TestHexDumpStringAllocatesOnce(t *testing.T) {
	dump := hex.Dump([]byte(strings.Repeat("0123456789abcde\x00", 512)))
	parsed, err := toHighLightedHexDump(dump, []string{"no such text"})
	require.NoError(t, err)
	require.Equal(t, dump, parsed.String())

	allocs := testing.AllocsPerRun(10, func() { _ = parsed.String() })
	require.LessOrEqual(t, allocs, 1.0)
}

func BenchmarkHighlightHexDump(b *testing.B) {
	op := &operators.Result{Matches: map[string][]string{"word": {"abc"}}}
	for _, size := range []int{10 << 10, 100 << 10, 400 << 10} {
		dump := hex.Dump([]byte(strings.Repeat("ok abc abc abc \x00", size/16)))
		b.Run(strconv.Itoa(size>>10)+"KB", func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				_ = Highlight(op, dump, false, true)
			}
		})
	}
}
