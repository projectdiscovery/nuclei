package responsehighlighter

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// legacyHighlight is the implementation this package used before the one-pass
// rewrite: it ran a full replace over the dump for every match. It stays here as
// the oracle the new path is checked against, so a change that colours one byte
// differently fails a test instead of shipping.
func legacyHighlight(values []string, pattern string, replaceToFunc func(v string) string) []string {
	rows := strings.Join(values, "\n")
	compiledPattern := regexp.MustCompile(pattern)
	for _, submatch := range compiledPattern.FindAllStringSubmatch(rows, -1) {
		var replaceTo string
		var replaceFrom string
		for _, matchedValueWithSuffix := range submatch[1:] {
			replaceFrom += matchedValueWithSuffix
			replaceTo += replaceToFunc(matchedValueWithSuffix)
		}
		rows = strings.ReplaceAll(rows, replaceFrom, replaceTo)
	}
	return strings.Split(rows, "\n")
}

func hexSectionPattern(snippet string) string {
	var pattern string
	for _, char := range snippet {
		pattern += fmt.Sprintf(`(%02x[ \n]+)`, char)
	}
	return pattern
}

func asciiSectionPattern(snippet string) string {
	var pattern string
	for _, char := range snippet {
		value := `\.`
		if IsASCIIPrintable(char) {
			value = regexp.QuoteMeta(string(char))
		}
		pattern += fmt.Sprintf(`(%s\n*)`, value)
	}
	return pattern
}

func hexSectionValues(dump string) []string {
	rows := hexDumpParsePattern.FindAllStringSubmatch(dump, -1)
	values := make([]string, 0, len(rows))
	for _, row := range rows {
		values = append(values, row[2])
	}
	return values
}

func asciiSectionValues(dump string) []string {
	rows := hexDumpParsePattern.FindAllStringSubmatch(dump, -1)
	values := make([]string, 0, len(rows))
	for _, row := range rows {
		values = append(values, row[3])
	}
	return values
}

// TestHighlightMatchesThePreviousImplementation covers the cases the one-pass
// rewrite could get wrong: a snippet repeated on every row, a snippet that wraps
// a row boundary, a snippet with a separator or a non-printable character in it,
// and a dump whose last row is short.
func TestHighlightMatchesThePreviousImplementation(t *testing.T) {
	bodies := []string{
		"abcdefghijklmn",
		strings.Repeat("abcabcabc", 40),
		"the same line, again and again and again",
		"a|b with a separator",
		"binary \x00\x01\x02 bytes and text",
		strings.Repeat("x", 200),
		strings.Repeat("a", 32),
		"0mxx0mx",
	}
	snippets := []string{"defghij", "abc", "aaa", "a|b", "same", "0mx", "\x00\x01", "again and again", "z"}

	hexColor := func(v string) string { return hexValuePattern.ReplaceAllString(v, addColor("$1")) }
	asciiColor := func(v string) string {
		if len(v) > 1 {
			return addColor(string(v[0])) + v[1:]
		}
		return addColor(v)
	}

	for _, body := range bodies {
		dump := hex.Dump([]byte(body))
		for _, snippet := range snippets {
			for _, section := range []struct {
				name    string
				values  []string
				pattern string
				color   func(string) string
			}{
				{"hex", hexSectionValues(dump), hexSectionPattern(snippet), hexColor},
				{"ascii", asciiSectionValues(dump), asciiSectionPattern(snippet), asciiColor},
			} {
				t.Run(fmt.Sprintf("%s/%q/%q", section.name, body[:min(len(body), 12)], snippet), func(t *testing.T) {
					require.Equal(t, legacyHighlight(section.values, section.pattern, section.color),
						highlight(section.values, section.pattern, section.color),
						"the one-pass highlight must colour exactly what the previous implementation did")
				})
			}
		}
	}
}

// TestHighlightMatchesThePreviousImplementationOnARepeatedRun covers the case a
// repeated character exposes: the previous implementation replaced the whole
// text once per match, so a run that matches at shifted positions was coloured
// where the match began, not only where the pattern found it. The repeated
// "a" body with the "aaa" snippet is that case, and the golden below pins it.
func TestHighlightMatchesThePreviousImplementationOnARepeatedRun(t *testing.T) {
	values := hexSectionValues(hex.Dump([]byte(strings.Repeat("a", 32))))
	hexColor := func(v string) string { return hexValuePattern.ReplaceAllString(v, addColor("$1")) }
	asciiValues := asciiSectionValues(hex.Dump([]byte(strings.Repeat("a", 32))))
	asciiColor := func(v string) string {
		if len(v) > 1 {
			return addColor(string(v[0])) + v[1:]
		}
		return addColor(v)
	}

	require.Equal(t, legacyHighlight(values, hexSectionPattern("aaa"), hexColor),
		highlight(values, hexSectionPattern("aaa"), hexColor))
	require.Equal(t, legacyHighlight(asciiValues, asciiSectionPattern("aaa"), asciiColor),
		highlight(asciiValues, asciiSectionPattern("aaa"), asciiColor))
}

// TestHexDumpHighlightIsStable pins that highlighting the same body twice gives
// the same bytes: the rewrite builds the result in one pass, and a second call
// must not see anything the first left behind.
func TestHexDumpHighlightIsStable(t *testing.T) {
	dump := hex.Dump([]byte(strings.Repeat("abcdefghij", 30)))

	first, err := toHighLightedHexDump(dump, "defghij")
	require.NoError(t, err)
	second, err := toHighLightedHexDump(dump, "defghij")
	require.NoError(t, err)

	require.Equal(t, first.String(), second.String())
}

// TestHexDumpHighlightGolden pins the exact bytes for a fixed body, so a change
// that is fast but colours one character differently fails here.
func TestHexDumpHighlightGolden(t *testing.T) {
	dump := hex.Dump([]byte("nuclei highlight golden body abcabcabc"))
	result, err := toHighLightedHexDump(dump, "abc")
	require.NoError(t, err)

	require.Equal(t,
		"00000000  6e 75 63 6c 65 69 20 68  69 67 68 6c 69 67 68 74  |nuclei highlight|\n"+
			"00000010  20 67 6f 6c 64 65 6e 20  62 6f 64 79 20 \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m \x1b[32m63\x1b[0m  | golden body \x1b[32ma\x1b[0m\x1b[32mb\x1b[0m\x1b[32mc\x1b[0m|\n"+
			"00000020  \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m \x1b[32m63\x1b[0m \x1b[32m61\x1b[0m \x1b[32m62\x1b[0m \x1b[32m63\x1b[0m                                 |\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m\x1b[32mc\x1b[0m\x1b[32ma\x1b[0m\x1b[32mb\x1b[0m\x1b[32mc\x1b[0m|\n",
		result.String())
}

// TestHighlightDoesNotNestColours pins one deliberate difference from the
// previous implementation. Its replace ran over the whole dump for every match,
// so a snippet whose coloured form still matched the pattern (a single
// character, which the pattern's own group matches again inside the colour
// codes) was coloured once per match, nesting ten colour codes for a ten
// character run. The one-pass walk colours each match once.
func TestHighlightDoesNotNestColours(t *testing.T) {
	values := []string{"xxxxxxxxxx"}
	pattern := asciiSectionPattern("x")
	color := func(v string) string { return addColor(v) }

	highlighted := highlight(values, pattern, color)
	require.Equal(t, []string{strings.Repeat(addColor("x"), 10)}, highlighted)
	require.NotContains(t, highlighted[0], addColor(addColor("x")), "a character is coloured once")
}

func benchmarkRows(count int) []string {
	rows := make([]string, count)
	for i := range rows {
		rows[i] = "ok abc abc abc ok"
	}
	return rows
}

// BenchmarkHighlight measures the hex section of a dump with the same snippet on
// every row, at two sizes: the second is four times the first, so the numbers
// show whether the cost follows the size or its square.
func BenchmarkHighlight(b *testing.B) {
	pattern := asciiSectionPattern("abc")
	color := func(v string) string { return addColor(v) }
	for _, count := range []int{200, 800} {
		b.Run(fmt.Sprintf("rows=%d", count), func(b *testing.B) {
			rows := benchmarkRows(count)
			b.ReportAllocs()
			for b.Loop() {
				_ = highlight(rows, pattern, color)
			}
		})
	}
}

// BenchmarkHighlightPrevious is the same measurement against the implementation
// this change replaces, so the before and after come from one run.
func BenchmarkHighlightPrevious(b *testing.B) {
	pattern := asciiSectionPattern("abc")
	color := func(v string) string { return addColor(v) }
	for _, count := range []int{200, 800} {
		b.Run(fmt.Sprintf("rows=%d", count), func(b *testing.B) {
			rows := benchmarkRows(count)
			b.ReportAllocs()
			for b.Loop() {
				_ = legacyHighlight(rows, pattern, color)
			}
		})
	}
}

// TestHighlightDoesNotNestColoursAcrossRows covers the single-character cases a
// row boundary exposes: the pattern captures "x\n" on one row and "x" on the
// next, so the runs differ and a replacement keyed on the run colours the second
// one inside the first one's wrapper. A character is coloured once here, and the
// codes stay well formed even when the character appears in one ("0" is in the
// reset code "ESC[0m").
func TestHighlightDoesNotNestColoursAcrossRows(t *testing.T) {
	asciiColor := func(v string) string {
		if len(v) > 1 {
			return addColor(string(v[0])) + v[1:]
		}
		return addColor(v)
	}

	cases := []struct {
		name    string
		body    string
		snippet string
		colours int
	}{
		{"a run ending at the row edge", strings.Repeat("b", 15) + "xx", "x", 2},
		{"a character inside a reset code", strings.Repeat("x", 15) + "00xxx", "0", 2},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			values := asciiSectionValues(hex.Dump([]byte(c.body)))
			got := strings.Join(highlight(values, asciiSectionPattern(c.snippet), asciiColor), "\n")

			require.Equal(t, c.colours, strings.Count(got, "\x1b[32m"), "each matched character is coloured once")
			require.Equal(t, c.colours, strings.Count(got, "\x1b[0m"), "every colour is closed once")
		})
	}
}

// A run whose coloured form holds the run again ("32" becomes "ESC[32m3..." and
// "ESC[32m2...") must not be replaced again for every match: the previous
// implementation doubled the text per match, which is exponential in the number
// of matches, and a remote response chooses how many matches there are. Such a
// run is coloured once, at its own position, so the output stays proportional to
// the input.
func TestHighlightBoundsASelfContainingRun(t *testing.T) {
	got := strings.Join(highlight(asciiSectionValues(hex.Dump([]byte("3232"))), asciiSectionPattern("32"), addColor), "")
	require.Equal(t, addColor("3")+addColor("2")+addColor("3")+addColor("2"), got,
		"each match is coloured once, and nothing is coloured inside the codes")
	require.NotContains(t, got, "\x1b[32m\x1b[32m")

	body := strings.Repeat("32", 64)
	values := asciiSectionValues(hex.Dump([]byte(body)))
	out := strings.Join(highlight(values, asciiSectionPattern("32"), addColor), "")
	require.Less(t, len(out), 30*len(strings.Join(values, "")),
		"the coloured output stays proportional to the input")
}
