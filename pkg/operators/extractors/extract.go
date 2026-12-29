package extractors

import (
	stdjson "encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xmlquery"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dslmarkers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"golang.org/x/net/html"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/xmldecl"
)

// ExtractRegex extracts text from a corpus and returns it
func (e *Extractor) ExtractRegex(corpus string) map[string]struct{} {
	results := make(map[string]struct{})

	// A negative group index is meaningless and would index match[-1] below,
	// which panics with "index out of range [-1]". Bail out early so a stray
	// "group: -1" in a template can't crash the whole scan.
	if e.RegexGroup < 0 {
		return results
	}

	groupPlusOne := e.RegexGroup + 1
	for _, regex := range e.regexCompiled {
		// skip prefix short-circuit for case-insensitive patterns
		rstr := regex.String()
		if !strings.Contains(rstr, "(?i") {
			if prefix, ok := regex.LiteralPrefix(); ok && prefix != "" {
				if !strings.Contains(corpus, prefix) {
					continue
				}
			}
		}

		submatches := regex.FindAllStringSubmatch(corpus, -1)

		for _, match := range submatches {
			if len(match) < groupPlusOne {
				continue
			}
			matchString := match[e.RegexGroup]
			// An optional group that did not take part in the match, or a pattern
			// that matched nothing, is not an extraction. ExtractDSL skips empty
			// results the same way.
			if matchString == "" {
				continue
			}

			if _, ok := results[matchString]; !ok {
				results[matchString] = struct{}{}
			}
		}
	}
	return results
}

// ExtractKval extracts key value pairs from a data map
func (e *Extractor) ExtractKval(data map[string]interface{}) map[string]struct{} {
	if e.CaseInsensitive {
		// Only the keys are compared without case. The values are returned
		// exactly as the response carried them.
		data = foldDataKeys(data)
	}

	results := make(map[string]struct{})
	for _, k := range e.KVal {
		item, ok := data[k]
		if !ok {
			continue
		}
		// A key that is present with a nil value carries nothing: it is the map
		// equivalent of a field the response never sent. types.ToString turns it
		// into an empty string, which would be recorded as an extraction the
		// response never carried. A key that is present and empty is still an
		// extraction, the same way a present but empty xpath attribute is.
		if item == nil {
			continue
		}
		itemString := types.ToString(item)
		if _, ok := results[itemString]; !ok {
			results[itemString] = struct{}{}
		}
	}
	return results
}

// ExtractXPath extracts items from text using XPath selectors
func (e *Extractor) ExtractXPath(corpus string) map[string]struct{} {
	if xmldecl.Has(corpus) {
		if results, err := e.extractXML(corpus); err == nil {
			return results
		}
		// The document claims to be XML but is not well-formed XML.
		// XHTML pages routinely carry an XML declaration while using
		// HTML5 void elements and named entities, which a strict XML
		// parser rejects. Fall back to the HTML parser instead of
		// returning no results.
	}
	return e.ExtractHTML(corpus)
}

// ExtractHTML extracts items from HTML using XPath selectors
func (e *Extractor) ExtractHTML(corpus string) map[string]struct{} {
	results := make(map[string]struct{})

	doc, err := htmlquery.Parse(strings.NewReader(corpus))
	if err != nil {
		return results
	}
	for _, k := range e.XPath {
		nodes, err := htmlquery.QueryAll(doc, k)
		if err != nil {
			continue
		}
		for _, node := range nodes {
			var value string

			if e.Attribute != "" {
				// A node without the attribute is not an extraction, but an
				// attribute that is present and empty (value="") is. The HTML parser
				// lowercases attribute names, so the name is compared without case.
				attrValue, ok := htmlAttrValue(node, e.Attribute)
				if !ok {
					continue
				}
				value = attrValue
			} else {
				value = htmlquery.InnerText(node)
				// A node with no text is not an extraction. A synthetic
				// attribute-axis result (//a/@href) keeps its value, even when empty.
				if value == "" && (node.Type != html.ElementNode || node.Parent != nil) {
					continue
				}
			}
			if _, ok := results[value]; !ok {
				results[value] = struct{}{}
			}
		}
	}
	return results
}

// ExtractXML extracts items from XML using XPath selectors. Documents that
// cannot be parsed as XML yield no results.
func (e *Extractor) ExtractXML(corpus string) map[string]struct{} {
	results, _ := e.extractXML(corpus)
	return results
}

// extractXML extracts items from XML using XPath selectors and reports the
// parse error, if any, so that callers can fall back to the HTML parser for
// documents that only claim to be XML.
func (e *Extractor) extractXML(corpus string) (map[string]struct{}, error) {
	results := make(map[string]struct{})

	doc, err := xmlquery.Parse(strings.NewReader(corpus))
	if err != nil {
		return results, err
	}

	for _, k := range e.XPath {
		nodes, err := xmlquery.QueryAll(doc, k)
		if err != nil {
			continue
		}
		for _, node := range nodes {
			var value string

			if e.Attribute != "" {
				if !xmlHasAttr(node, e.Attribute) {
					continue
				}
				value = node.SelectAttr(e.Attribute)
			} else {
				value = node.InnerText()
				if value == "" && node.Type != xmlquery.AttributeNode {
					continue
				}
			}
			if _, ok := results[value]; !ok {
				results[value] = struct{}{}
			}
		}
	}
	return results, nil
}

// ExtractJSON extracts text from a corpus using JQ queries and returns it
func (e *Extractor) ExtractJSON(corpus string) map[string]struct{} {
	results := make(map[string]struct{})

	var jsonObj interface{}

	// Decode numbers as json.Number, not float64: a float64 holds integers
	// exactly only up to 2^53, so an id like 741234567890123456 would read back
	// as 741234567890123500. gojq turns a json.Number into an int or a
	// *big.Int, which keeps every digit.
	// The whole corpus has to be one JSON value. The JSON implementation used
	// here accepts a document followed by other content, so `{"id":1} garbage`
	// and a second document both decoded and extracted from a corpus the
	// extractor used to reject.
	if !stdjson.Valid([]byte(corpus)) {
		return results
	}
	if err := json.UnmarshalUseNumber([]byte(corpus), &jsonObj); err != nil {
		return results
	}
	// gojq parses a number that does not fit an int or a float64 with big.Int,
	// in time quadratic in its length, so a response carrying one number of
	// millions of digits would hold the CPU for seconds. No such number fits a
	// float64, so the document extracted nothing before and still extracts
	// nothing.
	if hasSlowNumber(jsonObj) {
		return results
	}

	for _, k := range e.jsonCompiled {
		iter := k.Run(jsonObj)
		for {
			v, ok := iter.Next()
			if !ok {
				break
			}
			// gojq yields an error as a value when the query fails. It is not a
			// value to extract, and the query did not finish either: gojq resumes
			// from the outermost fork, so reading on turns an aggregate such as
			// `[.items[] | .id]` into a truncated array that looks complete, and
			// runs past a `halt`. The query failed, so none of its values is
			// trusted and the next compiled query starts from the top.
			if _, ok := v.(error); ok {
				break
			}
			// gojq turns a decimal or exponent literal too large for a float64,
			// such as 1e400, into an infinity. Skip any result that carries one
			// instead of reporting "+Inf"; the other results still extract.
			if hasNonFinite(v) {
				continue
			}
			// A nil is the absence of a value: jq yields it both for an explicit
			// null and for a key that is not there. Recording it as an empty
			// extraction is indistinguishable from extracting an empty string the
			// response really carried, and for an extractor-only template it prints
			// a result the response never had. An empty string is a value and is
			// still extracted.
			if v == nil {
				continue
			}
			var result string
			if res, err := types.JSONScalarToString(v); err == nil {
				result = res
			} else if res, err := json.Marshal(v); err == nil {
				result = string(res)
			} else {
				result = types.ToString(v)
			}
			if _, ok := results[result]; !ok {
				results[result] = struct{}{}
			}
		}
	}
	return results
}

// ExtractDSL execute the expression and returns the results
func (e *Extractor) ExtractDSL(data map[string]interface{}) map[string]struct{} {
	return e.ExtractDSLWithOptions(data, nil)
}

// ExtractDSLWithOptions evaluates cached expressions with the current scan's policy.
func (e *Extractor) ExtractDSLWithOptions(data map[string]interface{}, ctx *dsl.EvalContext) map[string]struct{} {
	results := make(map[string]struct{})

	for _, compiledExpression := range e.dslCompiled {
		expression := compiledExpression
		source := expression.String()
		values := data

		// An expression that holds template markers is resolved from the data
		// before it is evaluated, as a matcher's expression is.
		if resolved, marked, err := dslmarkers.ResolveIfPresent(source, data, ctx); marked {
			if err != nil {
				continue
			}

			// The resolved expression is the literal the marker sat in, and a
			// literal evaluates to its own contents. Compiling it again would
			// read those contents the way the expression language reads them,
			// so a date-shaped value would come back as Unix seconds instead of
			// the date the template named.
			if literal, ok := dslmarkers.SingleLiteral(resolved); ok {
				if literal != "" {
					results[literal] = struct{}{}
				}
				continue
			}

			resolved, values = dslmarkers.BindTimeLiterals(source, resolved, data, compiledExpression.Vars())
			// A value the scan supplied can make the resolved expression long but
			// not deep, so only its nesting is checked; one that is too deep is
			// skipped the way an expression that cannot be compiled is.
			if err := expressions.CheckExpressionNesting(resolved); err != nil {
				continue
			}

			recompiled, err := govaluate.NewEvaluableExpressionWithFunctions(resolved, dsl.HelperFunctions)
			if err != nil {
				continue
			}

			expression = recompiled
		}

		result, err := dsl.EvalWithContext(expression, values, ctx)
		// An expression that cannot be evaluated (missing parameters, which
		// dns dsl hits routinely, or any other error) only affects itself;
		// the remaining expressions still get to extract.
		if err != nil {
			continue
		}

		if result != nil {
			resultString := fmt.Sprint(result)
			if resultString != "" {
				results[resultString] = struct{}{}
			}
		}
	}
	return results
}

// foldDataKeys returns data with its keys folded to lower case, so a kval key can
// be matched without regard to case while the values stay exactly as the response
// carried them.
//
// Two keys that differ only in case fold to the same key. A key that is already
// lower case wins, and two spellings that are not lower case are settled by their
// byte order, so the extraction is the same on every run.
func foldDataKeys(data map[string]interface{}) map[string]interface{} {
	folded := make(map[string]interface{}, len(data))
	chosen := make(map[string]string, len(data))

	for key, value := range data {
		lower := strings.ToLower(key)
		if current, ok := chosen[lower]; ok && !foldedKeyWins(key, current, lower) {
			continue
		}
		chosen[lower] = key
		folded[lower] = value
	}

	return folded
}

// foldedKeyWins reports whether candidate is the key to keep when both it and
// current fold to folded. The lower case spelling wins, and two spellings that are
// not lower case are settled by their byte order.
func foldedKeyWins(candidate, current, folded string) bool {
	if candidate == folded {
		return true
	}
	if current == folded {
		return false
	}
	return candidate < current
}

// htmlAttrValue returns the value of an attribute of the node and whether the node
// carries it at all, comparing the name without case: the HTML parser lowercases
// attribute names in the document, so the name a template wrote keeps no case of
// its own. An XPath attribute match such as //a/@href comes back as a synthetic
// parentless element named after the attribute, which carries no attributes
// itself; its value is its text, and an empty one still counts as present.
//
// XML attribute names are case sensitive, so xmlHasAttr below keeps comparing them
// exactly.
func htmlAttrValue(n *html.Node, name string) (string, bool) {
	if n == nil {
		return "", false
	}
	if n.Type == html.ElementNode && n.Parent == nil && strings.EqualFold(n.Data, name) {
		return htmlquery.InnerText(n), true
	}
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val, true
		}
	}
	return "", false
}

// xmlHasAttr reports whether the node carries the attribute, even when its
// value is empty, resolving the name the way SelectAttr does: a prefixed name
// matches the prefix and local name, an unprefixed one only an attribute with
// no prefix. An XPath attribute match such as //item/@id is a synthetic
// AttributeNode named after the attribute.
func xmlHasAttr(n *xmlquery.Node, name string) bool {
	if n.Type == xmlquery.AttributeNode {
		return n.Data == name
	}
	space, local := "", name
	if i := strings.IndexByte(name, ':'); i > 0 {
		space, local = name[:i], name[i+1:]
	}
	for _, attr := range n.Attr {
		if attr.Name.Local == local && attr.Name.Space == space {
			return true
		}
	}
	return false
}

// maxJSONNumberLength bounds the length of a number literal handed to gojq.
// It is well above the 309 digits of the largest float64.
const maxJSONNumberLength = 1024

// hasSlowNumber reports whether a decoded document holds a number literal that
// gojq would parse in quadratic time, directly or inside a map or a slice. gojq
// parses a literal with big.Int unless it has a ".", "e" or "E" and fits a
// float64, so a literal longer than maxJSONNumberLength that does not is slow.
// A long fraction, with or without a small exponent, parses as a float and is
// not slow.
func hasSlowNumber(value interface{}) bool {
	switch typed := value.(type) {
	case json.Number:
		if len(typed) <= maxJSONNumberLength {
			return false
		}
		if !strings.ContainsAny(string(typed), ".eE") {
			return true
		}
		_, err := typed.Float64()
		return err != nil
	case map[string]interface{}:
		for _, item := range typed {
			if hasSlowNumber(item) {
				return true
			}
		}
	case []interface{}:
		for _, item := range typed {
			if hasSlowNumber(item) {
				return true
			}
		}
	}
	return false
}

// hasNonFinite reports whether a result carries an infinity or a NaN, directly or
// inside a map or a slice. A composite result reaches the same place a scalar
// does, and a value that cannot be marshaled would be printed by fmt instead.
func hasNonFinite(value interface{}) bool {
	switch typed := value.(type) {
	case float64:
		return math.IsInf(typed, 0) || math.IsNaN(typed)
	case map[string]interface{}:
		for _, item := range typed {
			if hasNonFinite(item) {
				return true
			}
		}
	case []interface{}:
		for _, item := range typed {
			if hasNonFinite(item) {
				return true
			}
		}
	}
	return false
}
