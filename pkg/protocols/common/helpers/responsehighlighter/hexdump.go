package responsehighlighter

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/projectdiscovery/gologger"
)

// [0-9a-fA-F]{8} {2} 	- hexdump indexes (8 character hex value followed by two spaces)
// [0-9a-fA-F]{2} + 	- 2 character long hex values followed by one or two space (potentially wrapped with an ASCII color code, see below)
// \x1b\[(\d;?)+m 		- ASCII color code pattern
// \x1b\[0m   	  		- ASCII color code reset
// \|(.*)\|\n			- ASCII representation of the input delimited by pipe characters
var hexDumpParsePattern = regexp.MustCompile(`([0-9a-fA-F]{8} {2})((?:(?:\x1b\[(?:\d;?)+m)?[0-9a-fA-F]{2}(?:\x1b\[0m)? +)+)\|(.*)\|\n`)
var hexValuePattern = regexp.MustCompile(`([a-fA-F0-9]{2})`)

type HighlightableHexDump struct {
	index []string
	hex   []string
	ascii []string
}

func NewHighlightableHexDump(rowSize int) HighlightableHexDump {
	return HighlightableHexDump{index: make([]string, 0, rowSize), hex: make([]string, 0, rowSize), ascii: make([]string, 0, rowSize)}
}

func (hexDump HighlightableHexDump) len() int {
	return len(hexDump.index)
}

func (hexDump HighlightableHexDump) String() string {
	size := 0
	for i := 0; i < hexDump.len(); i++ {
		size += len(hexDump.index[i]) + len(hexDump.hex[i]) + len(hexDump.ascii[i]) + len("||\n")
	}

	var b strings.Builder
	b.Grow(size)
	for i := 0; i < hexDump.len(); i++ {
		b.WriteString(hexDump.index[i])
		b.WriteString(hexDump.hex[i])
		b.WriteByte('|')
		b.WriteString(hexDump.ascii[i])
		b.WriteString("|\n")
	}
	return b.String()
}

func toHighLightedHexDump(hexDump string, snippetsToHighlight []string) (HighlightableHexDump, error) {
	hexDumpRowValues := hexDumpParsePattern.FindAllStringSubmatch(hexDump, -1)
	if hexDumpRowValues == nil || len(hexDumpRowValues) != strings.Count(hexDump, "\n") {
		message := "could not parse hexdump"
		gologger.Warning().Msg(message)

		return HighlightableHexDump{}, errors.New(message)
	}

	result := NewHighlightableHexDump(len(hexDumpRowValues))
	for _, currentHexDumpRowValues := range hexDumpRowValues {
		result.index = append(result.index, currentHexDumpRowValues[1])
		result.hex = append(result.hex, currentHexDumpRowValues[2])
		result.ascii = append(result.ascii, currentHexDumpRowValues[3])
	}
	return result.highlight(snippetsToHighlight), nil
}

func (hexDump HighlightableHexDump) highlight(snippetsToColor []string) HighlightableHexDump {
	return highlightAsciiSection(highlightHexSection(hexDump, snippetsToColor), snippetsToColor)
}

func highlightHexSection(hexDump HighlightableHexDump, snippetsToColor []string) HighlightableHexDump {
	patterns := make([]string, 0, len(snippetsToColor))
	for _, snippetToColor := range snippetsToColor {
		var snippetHexCharactersMatchPattern string
		for _, char := range snippetToColor {
			snippetHexCharactersMatchPattern += fmt.Sprintf(`(%02x[ \n]+)`, char)
		}
		patterns = append(patterns, snippetHexCharactersMatchPattern)
	}

	hexDump.hex = highlight(hexDump.hex, patterns, true, func(v string) string {
		return hexValuePattern.ReplaceAllString(v, addColor("$1"))
	})

	return hexDump
}

func highlightAsciiSection(hexDump HighlightableHexDump, snippetsToColor []string) HighlightableHexDump {
	patterns := make([]string, 0, len(snippetsToColor))
	for _, snippetToColor := range snippetsToColor {
		var snippetCharactersMatchPattern string
		for _, v := range snippetToColor {
			var value string
			if IsASCIIPrintable(v) {
				value = regexp.QuoteMeta(string(v))
			} else {
				value = `\.`
			}
			snippetCharactersMatchPattern += fmt.Sprintf(`(%s\n*)`, value)
		}
		patterns = append(patterns, snippetCharactersMatchPattern)
	}

	// one colour per character: a run of matched characters is not a single
	// value, and the newlines a pattern can capture are never marked
	hexDump.ascii = highlight(hexDump.ascii, patterns, false, func(v string) string {
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			b.WriteString(addColor(v[i : i+1]))
		}
		return b.String()
	})

	return hexDump
}

// highlight colours every match of every pattern in one pass over the rows.
//
// It used to replace one match at a time on the string it had just built, so a
// replacement was searched again by the next match. A match of "m" or "0" hits
// the colour codes the previous replacement wrote, splits them, and the
// terminal prints the remains of the codes as text.
//
// Overlapping matches colour their union: every byte a match covers is marked,
// and each run of marked bytes is handed to replaceToFunc once, so a byte is
// never coloured twice and never left plain. wholeGroup marks a whole capture
// group rather than its first byte, which is what the hex column needs: a value
// there is two characters plus its trailing spaces.
func highlight(values []string, patterns []string, wholeGroup bool, replaceToFunc func(v string) string) []string {
	rows := strings.Join(values, "\n")
	matched := make([]bool, len(rows))
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		compiledPattern := regexp.MustCompile(pattern)
		// Every occurrence, including one that starts inside a previous match:
		// the byte it adds to the union may be one no earlier match covered, so
		// the search resumes one byte past each start rather than past each end.
		for offset := 0; offset < len(rows); {
			match := compiledPattern.FindStringSubmatchIndex(rows[offset:])
			if match == nil {
				break
			}
			for i := range match {
				if match[i] >= 0 {
					match[i] += offset
				}
			}
			offset = match[0] + 1
			for group := 2; group+1 < len(match); group += 2 {
				if match[group] < 0 || match[group] == match[group+1] {
					continue
				}
				if wholeGroup {
					for i := match[group]; i < match[group+1]; i++ {
						matched[i] = true
					}
					continue
				}
				matched[match[group]] = true
			}
		}
	}

	var b strings.Builder
	b.Grow(len(rows) + 16)
	written := 0
	for i := 0; i < len(rows); {
		if !matched[i] {
			i++
			continue
		}
		end := i
		for end < len(rows) && matched[end] {
			end++
		}
		b.WriteString(rows[written:i])
		b.WriteString(replaceToFunc(rows[i:end]))
		written = end
		i = end
	}
	b.WriteString(rows[written:])
	return strings.Split(b.String(), "\n")
}

func HasBinaryContent(input string) bool {
	return !IsASCII(input)
}

// IsASCII tests whether a string consists only of ASCII characters or not
func IsASCII(input string) bool {
	for i := 0; i < len(input); i++ {
		if input[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func IsASCIIPrintable(input rune) bool {
	return input > 32 && input < unicode.MaxASCII
}
