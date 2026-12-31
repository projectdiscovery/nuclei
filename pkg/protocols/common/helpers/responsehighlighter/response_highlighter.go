package responsehighlighter

import (
	"sort"
	"strconv"
	"strings"

	"github.com/logrusorgru/aurora/v4"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
)

var colorFunction = aurora.Green

func Highlight(operatorResult *operators.Result, response string, noColor, hexDump bool) string {
	if operatorResult == nil || noColor {
		return response
	}
	matches := getSortedMatches(operatorResult)
	if len(matches) == 0 {
		return response
	}
	if !hexDump {
		return highlightASCII(matches, response)
	}

	// One parse and one build for every match: re-parsing the dump once per
	// match meant the next match was searched in the colour codes the previous
	// one had written.
	highlightedHexDump, err := toHighLightedHexDump(response, matches)
	if err != nil {
		return response
	}
	return highlightedHexDump.String()
}

// highlightASCII colours every occurrence of every match in one pass over the
// response. A single pass never scans a colour code it wrote, so a match such
// as "m" or "0" cannot split one.
//
// Overlapping matches colour their union: with matches "bcd" and "ab" on
// "abcd" every one of the four bytes is coloured, once. A byte that any match
// covers is never left plain, and a run of matched bytes is coloured in one
// call instead of one call per match.
func highlightASCII(matches []string, response string) string {
	type span struct{ start, end int }
	var spans []span
	for _, match := range matches {
		for offset := 0; offset < len(response); {
			i := strings.Index(response[offset:], match)
			if i < 0 {
				break
			}
			start := offset + i
			spans = append(spans, span{start, start + len(match)})
			// resume one byte in, so an occurrence that starts inside this one
			// is found as well: its bytes join the union below
			offset = start + 1
		}
	}
	if len(spans) == 0 {
		return response
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	// merge the spans that overlap or touch, so each run of matched bytes is
	// coloured once
	merged := spans[:1]
	for _, current := range spans[1:] {
		last := &merged[len(merged)-1]
		if current.start <= last.end {
			if current.end > last.end {
				last.end = current.end
			}
			continue
		}
		merged = append(merged, current)
	}

	var b strings.Builder
	b.Grow(len(response) + 16*len(merged))
	written := 0
	for _, current := range merged {
		b.WriteString(response[written:current.start])
		b.WriteString(addColor(response[current.start:current.end]))
		written = current.end
	}
	b.WriteString(response[written:])
	return b.String()
}

func getSortedMatches(operatorResult *operators.Result) []string {
	sortedMatches := make([]string, 0, len(operatorResult.Matches))
	seen := make(map[string]struct{})
	for _, matches := range operatorResult.Matches {
		for _, match := range matches {
			// An empty match would match at every position and colour nothing.
			if match == "" {
				continue
			}
			// A regex matcher returns every occurrence, so the same string can
			// come many times; each copy would search the whole response again
			// and add the same spans, which is quadratic in the response size.
			if _, ok := seen[match]; ok {
				continue
			}
			seen[match] = struct{}{}
			sortedMatches = append(sortedMatches, match)
		}
	}

	sort.Slice(sortedMatches, func(i, j int) bool {
		return len(sortedMatches[i]) > len(sortedMatches[j])
	})
	return sortedMatches
}

func CreateStatusCodeSnippet(response string, statusCode int) string {
	if strings.HasPrefix(response, "HTTP/") {
		strStatusCode := strconv.Itoa(statusCode)
		if idx := strings.Index(response, strStatusCode); idx >= 0 {
			return response[:idx+len(strStatusCode)]
		}
	}
	return ""
}

func addColor(value string) string {
	return colorFunction(value).String()
}
