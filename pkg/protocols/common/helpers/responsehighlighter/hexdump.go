package responsehighlighter

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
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
	var result string
	for i := 0; i < hexDump.len(); i++ {
		result += hexDump.index[i] + hexDump.hex[i] + "|" + hexDump.ascii[i] + "|\n"
	}
	return result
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

	hexDump.hex = highlight(hexDump.hex, patterns, func(v string) string {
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

	hexDump.ascii = highlight(hexDump.ascii, patterns, func(v string) string {
		if len(v) > 1 {
			return addColor(string(v[0])) + v[1:] // do not color new line characters
		}
		return addColor(v)
	})

	return hexDump
}

// highlight colours every match of every pattern in one pass over the rows.
//
// It used to replace one match at a time on the string it had just built, so a
// replacement was searched again by the next match. A match of "m" or "0" hits
// the colour codes the previous replacement wrote, splits them, and the
// terminal prints the remains of the codes as text.
func highlight(values []string, patterns []string, replaceToFunc func(v string) string) []string {
	rows := strings.Join(values, "\n")

	type span struct {
		start, end int
		colored    string
	}
	var spans []span
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		compiledPattern := regexp.MustCompile(pattern)
		// Every occurrence, including one that starts inside a previous match:
		// the accept pass below drops the overlap, and the occurrence after it
		// has to stay eligible, so the search resumes one byte past each start
		// rather than past each end.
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
			var colored strings.Builder
			// One colour call per capture group, which is what keeps a byte's
			// trailing spaces and newlines out of the colour.
			for group := 2; group+1 < len(match); group += 2 {
				if match[group] < 0 || match[group] == match[group+1] {
					continue
				}
				colored.WriteString(replaceToFunc(rows[match[group]:match[group+1]]))
			}
			spans = append(spans, span{match[0], match[1], colored.String()})
		}
	}
	if len(spans) == 0 {
		return strings.Split(rows, "\n")
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	var b strings.Builder
	b.Grow(len(rows) + 16*len(spans))
	written := 0
	for _, current := range spans {
		if current.start < written {
			continue
		}
		b.WriteString(rows[written:current.start])
		b.WriteString(current.colored)
		written = current.end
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
