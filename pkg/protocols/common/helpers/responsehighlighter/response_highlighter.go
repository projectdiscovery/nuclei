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

	// The dump is parsed and built once for every match, so a match is never
	// searched in the colour codes written for another one.
	highlightedHexDump, err := toHighLightedHexDump(response, matches)
	if err != nil {
		return response
	}
	return highlightedHexDump.String()
}

// highlightASCII colours every occurrence of every match in one pass over the
// response. A single pass never scans a colour code it wrote, so a match such
// as "m" or "0" cannot split one. strings.Replacer takes the first pair that
// matches at a position, and the matches arrive longest first.
func highlightASCII(matches []string, response string) string {
	pairs := make([]string, 0, 2*len(matches))
	for _, match := range matches {
		pairs = append(pairs, match, addColor(match))
	}
	return strings.NewReplacer(pairs...).Replace(response)
}

func getSortedMatches(operatorResult *operators.Result) []string {
	sortedMatches := make([]string, 0, len(operatorResult.Matches))
	for _, matches := range operatorResult.Matches {
		for _, match := range matches {
			// An empty match would match at every position and colour nothing.
			if match != "" {
				sortedMatches = append(sortedMatches, match)
			}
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
		return response[:strings.Index(response, strStatusCode)+len(strStatusCode)]
	}
	return ""
}

func addColor(value string) string {
	return colorFunction(value).String()
}
