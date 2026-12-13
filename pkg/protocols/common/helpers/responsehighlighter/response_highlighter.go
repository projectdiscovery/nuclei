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
// response, longest match first at each position.
//
// Replacing one match at a time rewrote text that had already been coloured:
// a match that appears inside an ANSI escape sequence, "m" or "0" for example,
// split the codes of an earlier match and the terminal printed the remains of
// them as text. Colouring a whole match in one call instead of one call per
// character also removes an allocation per character of every match.
func highlightASCII(matches []string, response string) string {
	// One pass, with every match known up front, so a replacement is never
	// scanned again. Replacing one match at a time rewrote the ANSI codes of an
	// earlier match whenever a match appeared inside them, "m" or "0" for
	// example, and the terminal printed the remains of the codes as text.
	// strings.Replacer prefers the first pair that matches at a position, and
	// the matches arrive longest first.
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
