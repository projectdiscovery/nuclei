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
	// Sized up front: a dump built with += costs the square of its row count.
	size := 0
	for i := 0; i < hexDump.len(); i++ {
		size += len(hexDump.index[i]) + len(hexDump.hex[i]) + len(hexDump.ascii[i]) + 3
	}

	var result strings.Builder
	result.Grow(size)
	for i := 0; i < hexDump.len(); i++ {
		result.WriteString(hexDump.index[i])
		result.WriteString(hexDump.hex[i])
		result.WriteString("|")
		result.WriteString(hexDump.ascii[i])
		result.WriteString("|\n")
	}
	return result.String()
}

func toHighLightedHexDump(hexDump, snippetToHighlight string) (HighlightableHexDump, error) {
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
	return result.highlight(snippetToHighlight), nil
}

func (hexDump HighlightableHexDump) highlight(snippetToColor string) HighlightableHexDump {
	return highlightAsciiSection(highlightHexSection(hexDump, snippetToColor), snippetToColor)
}

func highlightHexSection(hexDump HighlightableHexDump, snippetToColor string) HighlightableHexDump {
	var snippetHexCharactersMatchPattern string
	for _, char := range snippetToColor {
		snippetHexCharactersMatchPattern += fmt.Sprintf(`(%02x[ \n]+)`, char)
	}

	hexDump.hex = highlight(hexDump.hex, snippetHexCharactersMatchPattern, func(v string) string {
		return hexValuePattern.ReplaceAllString(v, addColor("$1"))
	})

	return hexDump
}

func highlightAsciiSection(hexDump HighlightableHexDump, snippetToColor string) HighlightableHexDump {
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

	hexDump.ascii = highlight(hexDump.ascii, snippetCharactersMatchPattern, func(v string) string {
		if len(v) > 1 {
			return addColor(string(v[0])) + v[1:] // do not color new line characters
		}
		return addColor(v)
	})

	return hexDump
}

// highlight colours every match of the pattern in the joined rows.
//
// A one-character snippet is the documented exception. Its coloured form
// contains the character, so the previous implementation coloured it again on
// every later match, nesting a colour code per character of a run; each match is
// coloured once here, at its own position.
//
// A longer snippet keeps the output the previous implementation produced, which
// replaced every occurrence of each matched run in the whole dump rather than
// the position the pattern found. Replacing a run a second time finds nothing
// left to do, so each distinct run is replaced once instead of once per match,
// which is the same bytes for a fraction of the work. A run whose coloured form
// still contains the run ("32" becomes "ESC[32m3...") does not have that
// property, and there the previous loop is followed match by match.
func highlight(values []string, snippetCharactersMatchPattern string, replaceToFunc func(v string) string) []string {
	rows := strings.Join(values, "\n")
	compiledPattern := regexp.MustCompile(snippetCharactersMatchPattern)

	if compiledPattern.NumSubexp() == 1 || selfContainingRun(compiledPattern, rows, replaceToFunc) {
		return highlightOnce(rows, compiledPattern, replaceToFunc)
	}

	// gone records a run the text no longer holds, so a later match of the same
	// run is skipped: replacing a run that is not there changes nothing. It is
	// only true until a replacement that changes the text, which can create the
	// run again where a colour code ends and the text that follows it begins
	// ("0mx" reappears across "ESC[0m" and a following "x"), so the other entries
	// are cleared then and only then. A replacement that changes nothing leaves
	// them alone: clearing on those would make every absent run invalidate the
	// rest, and a dump with two runs alternating would scan itself again for each
	// match, which is the cost this rewrite exists to remove.
	gone := make(map[string]bool)
	for _, submatch := range compiledPattern.FindAllStringSubmatch(rows, -1) {
		var replaceFrom, replaceTo strings.Builder
		for _, matchedValueWithSuffix := range submatch[1:] {
			replaceFrom.WriteString(matchedValueWithSuffix)
			replaceTo.WriteString(replaceToFunc(matchedValueWithSuffix))
		}
		from, to := replaceFrom.String(), replaceTo.String()
		if gone[from] {
			continue
		}
		before := len(rows)
		rows = strings.ReplaceAll(rows, from, to)
		if len(rows) == before {
			// Nothing was there to replace, so the run is absent and stays so
			// until a replacement changes the text.
			gone[from] = true
			continue
		}
		for run := range gone {
			gone[run] = false
		}
		gone[from] = !strings.Contains(rows, from)
	}

	return strings.Split(rows, "\n")
}

// selfContainingRun reports whether colouring a run writes the run again: "32"
// becomes "ESC[32m3...ESC[32m2...", which holds "32" twice. Replacing every
// occurrence of such a run for every match doubles the text per match, which is
// exponential in the number of matches and is what a remote response would cost.
// Those runs are coloured once, at their own positions.
func selfContainingRun(compiledPattern *regexp.Regexp, rows string, replaceToFunc func(v string) string) bool {
	for _, submatch := range compiledPattern.FindAllStringSubmatch(rows, -1) {
		var from, to strings.Builder
		for _, matchedValueWithSuffix := range submatch[1:] {
			from.WriteString(matchedValueWithSuffix)
			to.WriteString(replaceToFunc(matchedValueWithSuffix))
		}
		if strings.Contains(to.String(), from.String()) {
			return true
		}
	}
	return false
}

// highlightOnce writes the coloured form of every match at its own position, so
// a character is coloured once however many times the pattern matches it inside
// the codes written before it.
func highlightOnce(rows string, compiledPattern *regexp.Regexp, replaceToFunc func(v string) string) []string {
	matches := compiledPattern.FindAllStringSubmatchIndex(rows, -1)
	if len(matches) == 0 {
		return strings.Split(rows, "\n")
	}

	var result strings.Builder
	result.Grow(len(rows))
	written := 0
	for _, match := range matches {
		if match[0] < written {
			continue
		}
		result.WriteString(rows[written:match[0]])
		for group := 2; group+1 < len(match); group += 2 {
			if match[group] < 0 {
				continue
			}
			result.WriteString(replaceToFunc(rows[match[group]:match[group+1]]))
		}
		written = match[1]
	}
	result.WriteString(rows[written:])

	return strings.Split(result.String(), "\n")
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
