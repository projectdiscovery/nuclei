package operators

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/excludematchers"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// Operators contains the operators that can be applied on protocols
type Operators struct {
	// description: |
	//   Matchers contains the detection mechanism for the request to identify
	//   whether the request was successful by doing pattern matching
	//   on request/responses.
	//
	//   Multiple matchers can be combined with `matcher-condition` flag
	//   which accepts either `and` or `or` as argument.
	Matchers []*matchers.Matcher `yaml:"matchers,omitempty" json:"matchers,omitempty" jsonschema:"title=matchers to run on response,description=Detection mechanism to identify whether the request was successful by doing pattern matching"`
	// description: |
	//   Extractors contains the extraction mechanism for the request to identify
	//   and extract parts of the response.
	Extractors []*extractors.Extractor `yaml:"extractors,omitempty" json:"extractors,omitempty" jsonschema:"title=extractors to run on response,description=Extractors contains the extraction mechanism for the request to identify and extract parts of the response"`
	// description: |
	//   MatchersCondition is the condition between the matchers. Default is OR.
	// values:
	//   - "and"
	//   - "or"
	MatchersCondition string `yaml:"matchers-condition,omitempty" json:"matchers-condition,omitempty" jsonschema:"title=condition between the matchers,description=Conditions between the matchers,enum=and,enum=or"`
	// cached variables that may be used along with request.
	matchersCondition matchers.ConditionType

	// TemplateID is the ID of the template for matcher
	TemplateID string `json:"-" yaml:"-" jsonschema:"-"`
	// ExcludeMatchers is a list of excludeMatchers items
	ExcludeMatchers *excludematchers.ExcludeMatchers `json:"-" yaml:"-" jsonschema:"-"`
}

// Compile compiles the operators as well as their corresponding matchers and extractors
func (operators *Operators) Compile() error {
	if operators.MatchersCondition != "" {
		condition, ok := matchers.ConditionTypes[operators.MatchersCondition]
		// An unknown condition must not silently fall back to the zero value:
		// it behaves as OR at match time, so an unsupported value like "xor" would report
		// findings when any single matcher matches.
		if !ok {
			return fmt.Errorf("unknown matchers-condition specified: %s", operators.MatchersCondition)
		}
		operators.matchersCondition = condition
	} else {
		operators.matchersCondition = matchers.ORCondition
	}

	for _, matcher := range operators.Matchers {
		if err := matcher.CompileMatchers(); err != nil {
			return errors.Wrap(err, "could not compile matcher")
		}
	}
	for _, extractor := range operators.Extractors {
		if err := extractor.CompileExtractors(); err != nil {
			return errors.Wrap(err, "could not compile extractor")
		}
	}
	return nil
}

func (operators *Operators) HasDSL() bool {
	for _, matcher := range operators.Matchers {
		if len(matcher.DSL) > 0 {
			return true
		}
	}

	for _, extractor := range operators.Extractors {
		if len(extractor.DSL) > 0 {
			return true
		}
	}

	return false
}

// GetMatchersCondition returns the condition for the matchers
func (operators *Operators) GetMatchersCondition() matchers.ConditionType {
	return operators.matchersCondition
}

// NeedsResponse returns true if any matcher or extractor requires the full response.
func (operators *Operators) NeedsResponse() bool {
	if operators == nil {
		return false
	}
	for _, matcher := range operators.Matchers {
		if matcher.NeedsResponse() {
			return true
		}
	}
	for _, extractor := range operators.Extractors {
		if extractor.NeedsResponse() {
			return true
		}
	}
	return false
}

// Result is a result structure created from operators running on data.
type Result struct {
	// Matched is true if any matchers matched
	Matched bool
	// Extracted is true if any result type values were extracted
	Extracted bool
	// Matches is a map of matcher names that we matched
	Matches map[string][]string
	// Extracts contains all the data extracted from inputs
	Extracts map[string][]string
	// OutputExtracts is the list of extracts to be displayed on screen.
	OutputExtracts []string
	// IteratedExtracts holds one group of extracted values per element of a
	// list part read by an iterate-all extractor, in element order. A group
	// is empty when that element extracted nothing. Result events are built
	// one per non-empty group, so each list element is reported separately
	// instead of every value landing in a single event.
	IteratedExtracts [][]string
	// IteratedExtractorName is the name of the first iterate-all extractor
	// that produced IteratedExtracts, used as the extractor name of the
	// per-element result events.
	IteratedExtractorName string
	outputUnique          map[string]struct{}

	// DynamicValues contains any dynamic values to be templated
	DynamicValues map[string][]string
	// PayloadValues contains payload values provided by user. (Optional)
	PayloadValues map[string]interface{}

	// Optional lineCounts for file protocol
	LineCount string
	// Operators is reference to operators that generated this result (Read-Only)
	Operators *Operators
}

func (result *Result) HasMatch(name string) bool {
	return result.hasItem(name, result.Matches)
}

func (result *Result) HasExtract(name string) bool {
	return result.hasItem(name, result.Extracts)
}

func (result *Result) hasItem(name string, m map[string][]string) bool {
	for matchName := range m {
		if strings.EqualFold(name, matchName) {
			return true
		}
	}
	return false
}

// MakeDynamicValuesCallback takes an input dynamic values map and calls
// the callback function with all variations of the data in input in form
// of map[string]string (interface{}).
func MakeDynamicValuesCallback(input map[string][]string, iterateAllValues bool, callback func(map[string]interface{}) bool) {
	output := make(map[string]interface{}, len(input))

	if !iterateAllValues {
		for k, v := range input {
			if len(v) > 0 {
				output[k] = v[0]
			}
		}
		callback(output)
		return
	}
	inputIndex := make(map[string]int, len(input))

	var maxValue int
	for _, v := range input {
		if len(v) > maxValue {
			maxValue = len(v)
		}
	}

	for i := 0; i < maxValue; i++ {
		for k, v := range input {
			if len(v) == 0 {
				continue
			}
			if len(v) == 1 {
				output[k] = v[0]
				continue
			}
			if gotIndex, ok := inputIndex[k]; !ok {
				inputIndex[k] = 0
				output[k] = v[0]
			} else {
				newIndex := gotIndex + 1
				if newIndex >= len(v) {
					output[k] = v[len(v)-1]
					continue
				}
				output[k] = v[newIndex]
				inputIndex[k] = newIndex
			}
		}
		// skip if the callback says so
		if callback(output) {
			return
		}
	}
}

// Merge merges a result structure into the other.
func (r *Result) Merge(result *Result) {
	if !r.Matched && result.Matched {
		r.Matched = result.Matched
	}
	if !r.Extracted && result.Extracted {
		r.Extracted = result.Extracted
	}

	for k, v := range result.Matches {
		r.Matches[k] = sliceutil.Dedupe(append(r.Matches[k], v...))
	}
	for k, v := range result.Extracts {
		r.Extracts[k] = sliceutil.Dedupe(append(r.Extracts[k], v...))
	}

	r.outputUnique = make(map[string]struct{})
	output := r.OutputExtracts
	r.OutputExtracts = make([]string, 0, len(output))
	for _, v := range output {
		if _, ok := r.outputUnique[v]; !ok {
			r.outputUnique[v] = struct{}{}
			r.OutputExtracts = append(r.OutputExtracts, v)
		}
	}
	for _, v := range result.OutputExtracts {
		if _, ok := r.outputUnique[v]; !ok {
			r.outputUnique[v] = struct{}{}
			r.OutputExtracts = append(r.OutputExtracts, v)
		}
	}
	for k, v := range result.DynamicValues {
		if _, ok := r.DynamicValues[k]; !ok {
			r.DynamicValues[k] = v
		} else {
			r.DynamicValues[k] = sliceutil.Dedupe(append(r.DynamicValues[k], v...))
		}
	}
	// Groups from another result describe other responses, so they are
	// appended rather than zipped by element index the way the extractors
	// of a single Execute call are.
	r.IteratedExtracts = append(r.IteratedExtracts, result.IteratedExtracts...)
	if r.IteratedExtractorName == "" {
		r.IteratedExtractorName = result.IteratedExtractorName
	}
	maps.Copy(r.PayloadValues, result.PayloadValues)
}

// MatchFunc performs matching operation for a matcher on model and returns true or false.
type MatchFunc func(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string)

// ExtractFunc performs extracting operation for an extractor on model and returns true or false.
type ExtractFunc func(data map[string]interface{}, matcher *extractors.Extractor) map[string]struct{}

// Execute executes the operators on data and returns a result structure
func (operators *Operators) Execute(data map[string]interface{}, match MatchFunc, extract ExtractFunc, isDebug bool) (*Result, bool) {
	matcherCondition := operators.GetMatchersCondition()

	var matches bool
	result := &Result{
		Matches:       make(map[string][]string),
		Extracts:      make(map[string][]string),
		DynamicValues: make(map[string][]string),
		outputUnique:  make(map[string]struct{}),
		Operators:     operators,
	}

	// Seed the audit map before extractors may trigger MergeMaps below. That
	// merge builds a new outer map and only shallow-copies values, so a map
	// created on first write after the merge would live on the local copy and
	// never reach the caller's InternalEvent. Seeding first keeps one shared
	// inner map for MatchLLM and AttachLLMAudits.
	seedLLMAuditMap(data, operators.Matchers)

	// state variable to check if all extractors are internal
	var allInternalExtractors = true

	runExtractor := func(extractor *extractors.Extractor) {
		var extractorResults []string
		// Extractors return a set; iterate it in sorted order so the output,
		// the Extracts list and the dynamic values do not depend on Go's
		// random map iteration order from run to run.
		sortedMatches := extractSorted(data, extractor, extract, result)
		for _, match := range sortedMatches {
			extractorResults = append(extractorResults, match)

			if extractor.Internal {
				if data, ok := result.DynamicValues[extractor.Name]; !ok {
					result.DynamicValues[extractor.Name] = []string{match}
				} else {
					result.DynamicValues[extractor.Name] = append(data, match)
				}
			} else {
				if _, ok := result.outputUnique[match]; !ok {
					result.OutputExtracts = append(result.OutputExtracts, match)
					result.outputUnique[match] = struct{}{}
				}
			}
		}
		if len(extractorResults) > 0 && !extractor.Internal && extractor.Name != "" {
			result.Extracts[extractor.Name] = extractorResults
		}
		// update data with whatever was extracted doesn't matter if it is internal or not (skip unless it empty)
		if len(extractorResults) > 0 {
			data[extractor.Name] = getExtractedValue(extractorResults)
		}
	}

	// An llm extractor costs a model round trip, so it waits until a matcher
	// has confirmed the response is worth reading. An internal one still runs
	// eagerly: it feeds dynamic values that the matchers themselves consume.
	var deferredExtractors []*extractors.Extractor

	// Start with the extractors first and evaluate them.
	for _, extractor := range operators.Extractors {
		if !extractor.Internal && allInternalExtractors {
			allInternalExtractors = false
		}
		if extractor.GetType() == extractors.LLMExtractor && !extractor.Internal {
			deferredExtractors = append(deferredExtractors, extractor)
			continue
		}
		runExtractor(extractor)
	}

	// expose dynamic values to same request matchers
	if len(result.DynamicValues) > 0 {
		dataDynamicValues := make(map[string]interface{})
		for dynName, dynValues := range result.DynamicValues {
			if len(dynValues) > 1 {
				for dynIndex, dynValue := range dynValues {
					dynKeyName := fmt.Sprintf("%s%d", dynName, dynIndex)
					dataDynamicValues[dynKeyName] = dynValue
				}
				dataDynamicValues[dynName] = dynValues
			} else {
				dataDynamicValues[dynName] = dynValues[0]
			}

		}
		data = generators.MergeMaps(data, dataDynamicValues)
	}

	// evaluate runs one matcher and reports whether an AND condition has already
	// failed, which decides the result without running anything else.
	evaluate := func(matcherIndex int, matcher *matchers.Matcher) (failedAND bool) {
		// Skip matchers that are in the blocklist
		if operators.ExcludeMatchers != nil {
			if operators.ExcludeMatchers.Match(operators.TemplateID, matcher.Name) {
				return false
			}
		}
		if isMatch, matched := matchIterated(data, matcher, match); isMatch {
			if isDebug { // matchers without an explicit name or with AND condition should only be made visible if debug is enabled
				matcherName := GetMatcherName(matcher, matcherIndex)
				result.Matches[matcherName] = matched
			} else { // if it's a "named" matcher with OR condition, then display it
				if matcherCondition == matchers.ORCondition && matcher.Name != "" {
					result.Matches[matcher.Name] = matched
				} else if matcherCondition == matchers.ORCondition && matcher.GetType() == matchers.LLMMatcher {
					// An unnamed OR result has no matcher name, so its audit is
					// looked up under the empty name. Record the deciding
					// matcher's audit there, since earlier rejected llm matchers
					// also left audits under their own keys.
					if audits, ok := data[matchers.AuditEventKey].(map[string]*matchers.LLMAudit); ok {
						if audit := audits[matcher.LLMAuditKey()]; audit != nil {
							audits[""] = audit
						}
					}
				}
			}
			matches = true
			return false
		}
		return matcherCondition == matchers.ANDCondition
	}

	// Cheap matchers run first whatever order the author wrote them in, because
	// an llm matcher costs a model round trip. The original index is carried
	// through so unnamed matchers keep the names they had before.
	var hasLLMMatcher bool
	for matcherIndex, matcher := range operators.Matchers {
		if matcher.GetType() == matchers.LLMMatcher {
			hasLLMMatcher = true
			continue
		}
		if evaluate(matcherIndex, matcher) {
			if len(result.DynamicValues) > 0 {
				return result, true
			}
			return result, false
		}
	}

	if hasLLMMatcher {
		for matcherIndex, matcher := range operators.Matchers {
			if matcher.GetType() != matchers.LLMMatcher {
				continue
			}
			// Under OR a cheap matcher has already decided this, and the model
			// cannot change the outcome, so the call is not worth making.
			if matcherCondition == matchers.ORCondition && matches {
				break
			}
			if evaluate(matcherIndex, matcher) {
				if len(result.DynamicValues) > 0 {
					return result, true
				}
				return result, false
			}
		}
	}

	// The response is worth reading now, so the deferred llm extractors run.
	if len(deferredExtractors) > 0 && (matches || len(operators.Matchers) == 0) {
		for _, extractor := range deferredExtractors {
			runExtractor(extractor)
		}
	}

	result.Matched = matches
	result.Extracted = len(result.OutputExtracts) > 0
	if len(result.DynamicValues) > 0 && allInternalExtractors {
		// only return early if all extractors are internal
		// if some are internal and some are not then followthrough
		return result, true
	}

	// Don't print if we have matchers, and they have not matched, regardless of extractor
	if len(operators.Matchers) > 0 && !matches {
		// if dynamic values are present then it is not a failure
		if len(result.DynamicValues) > 0 {
			return result, true
		}
		return nil, false
	}
	// Write a final string of output if matcher type is
	// AND or if we have extractors for the mechanism too.
	if len(result.Extracts) > 0 || len(result.OutputExtracts) > 0 || matches {
		return result, true
	}
	// if dynamic values are present then it is not a failure
	if len(result.DynamicValues) > 0 {
		return result, true
	}
	return nil, false
}

// partElements returns the elements of the list held by part. The part may
// hold a slice or array directly, or a string holding a JSON array: a
// javascript template exports values as strings, so a list reaches the
// operators as ExportAs("users", to_json(users)) or Export(to_json(users))
// with part: response. Any other string, and a byte slice, is a single
// corpus rather than a list, so it reports false and the operator runs once
// on it as before.
func partElements(data map[string]interface{}, part string) ([]interface{}, bool) {
	if part == "" || data == nil {
		return nil, false
	}
	item, ok := data[part]
	if !ok || item == nil {
		return nil, false
	}
	if text, isString := item.(string); isString {
		trimmed := strings.TrimSpace(text)
		if !strings.HasPrefix(trimmed, "[") {
			return nil, false
		}
		decoder := json.NewDecoder(strings.NewReader(trimmed))
		decoder.UseNumber()
		var elements []interface{}
		if err := decoder.Decode(&elements); err != nil || decoder.More() {
			return nil, false
		}
		return elements, true
	}
	if _, isBytes := item.([]byte); isBytes {
		return nil, false
	}
	value := reflect.ValueOf(item)
	if value.Kind() != reflect.Slice && value.Kind() != reflect.Array {
		return nil, false
	}
	elements := make([]interface{}, value.Len())
	for i := range elements {
		elements[i] = value.Index(i).Interface()
	}
	return elements, true
}

// elementCorpus renders one list element for an operator that reads its part
// as text. A struct or map element (a javascript module returning []ADObject,
// say) has no useful %v form for a json, word or regex operator, so it is
// marshalled to JSON, which is also the shape the json extractor's queries
// are written against. Strings and byte slices pass through untouched, and
// a DSL operator keeps the element itself so expressions can read its fields
// through the part variable.
func elementCorpus(element interface{}, asJSON bool) interface{} {
	if !asJSON {
		return element
	}
	switch element.(type) {
	case string, []byte, nil:
		return element
	}
	encoded, err := json.Marshal(element)
	if err != nil {
		return element
	}
	return string(encoded)
}

// extractSorted runs an extractor and returns its values in a stable order.
// An iterate-all extractor over a list part runs once per element: the part
// is swapped for the element (rendered as JSON for a json extractor) so
// every protocol's extract function sees the same shape it sees for a scalar
// part, the per-element values are recorded on the result as groups for
// separate result events, and the original list is restored before
// returning. Values are de-duplicated across elements for the flat list,
// while each group keeps its own values even when another element produced
// the same one.
func extractSorted(data map[string]interface{}, extractor *extractors.Extractor, extract ExtractFunc, result *Result) []string {
	if extractor.IterateAll {
		if elements, ok := partElements(data, extractor.Part); ok {
			original := data[extractor.Part]
			defer func() { data[extractor.Part] = original }()

			for len(result.IteratedExtracts) < len(elements) {
				result.IteratedExtracts = append(result.IteratedExtracts, nil)
			}
			if result.IteratedExtractorName == "" {
				result.IteratedExtractorName = extractor.Name
			}

			var all []string
			seen := make(map[string]struct{})
			for i, element := range elements {
				data[extractor.Part] = elementCorpus(element, extractor.GetType() == extractors.JSONExtractor)
				group := sortedSet(extract(data, extractor))
				for _, match := range group {
					if !slices.Contains(result.IteratedExtracts[i], match) {
						result.IteratedExtracts[i] = append(result.IteratedExtracts[i], match)
					}
					if _, dup := seen[match]; !dup {
						seen[match] = struct{}{}
						all = append(all, match)
					}
				}
			}
			return all
		}
	}
	return sortedSet(extract(data, extractor))
}

func sortedSet(values map[string]struct{}) []string {
	sorted := make([]string, 0, len(values))
	for value := range values {
		sorted = append(sorted, value)
	}
	slices.Sort(sorted)
	return sorted
}

// matchIterated runs a matcher, once per element for an iterate-all matcher
// over a list part. It matches when any element matches and collects the
// matched snippets of every matching element, de-duplicated in element
// order. The original list is restored before returning.
func matchIterated(data map[string]interface{}, matcher *matchers.Matcher, match MatchFunc) (bool, []string) {
	if matcher.IterateAll {
		if elements, ok := partElements(data, matcher.Part); ok {
			original := data[matcher.Part]
			defer func() { data[matcher.Part] = original }()

			var matchedAll []string
			anyMatch := false
			for _, element := range elements {
				data[matcher.Part] = elementCorpus(element, matcher.GetType() != matchers.DSLMatcher)
				isMatch, matched := match(data, matcher)
				if !isMatch {
					continue
				}
				anyMatch = true
				for _, snippet := range matched {
					if !slices.Contains(matchedAll, snippet) {
						matchedAll = append(matchedAll, snippet)
					}
				}
			}
			return anyMatch, matchedAll
		}
	}
	return match(data, matcher)
}

// GetMatcherName returns matchername of given matcher
func GetMatcherName(matcher *matchers.Matcher, matcherIndex int) string {
	if matcher.Name != "" {
		return matcher.Name
	} else {
		return matcher.Type.String() + "-" + strconv.Itoa(matcherIndex+1) // making the index start from 1 to be more readable
	}
}

// ExecuteInternalExtractors executes internal dynamic extractors
func (operators *Operators) ExecuteInternalExtractors(data map[string]interface{}, extract ExtractFunc) map[string]interface{} {
	dynamicValues := make(map[string]interface{})

	// Start with the extractors first and evaluate them.
	for _, extractor := range operators.Extractors {
		if !extractor.Internal {
			continue
		}
		extracted := extract(data, extractor)
		if len(extracted) == 0 {
			continue
		}
		// Sort so the first match kept is the same on every run, matching Execute.
		sortedMatches := make([]string, 0, len(extracted))
		for match := range extracted {
			sortedMatches = append(sortedMatches, match)
		}
		slices.Sort(sortedMatches)
		if _, ok := dynamicValues[extractor.Name]; !ok {
			dynamicValues[extractor.Name] = sortedMatches[0]
		}
	}
	return dynamicValues
}

// seedLLMAuditMap puts an empty audit map on data before Execute may replace
// that map with MergeMaps. MatchLLM writes into the shared inner map; the
// caller's InternalEvent keeps the same reference and AttachLLMAudits can read it.
func seedLLMAuditMap(data map[string]interface{}, matchersList []*matchers.Matcher) {
	if data == nil {
		return
	}
	var needsSeed bool
	for _, matcher := range matchersList {
		if matcher != nil && matcher.GetType() == matchers.LLMMatcher {
			needsSeed = true
			break
		}
	}
	if !needsSeed {
		return
	}
	if _, ok := data[matchers.AuditEventKey].(map[string]*matchers.LLMAudit); ok {
		return
	}
	data[matchers.AuditEventKey] = make(map[string]*matchers.LLMAudit)
}

// IsEmpty determines if the operator has matchers or extractors
func (operators *Operators) IsEmpty() bool {
	return operators.Len() == 0
}

// Len calculates the sum of the number of matchers and extractors
func (operators *Operators) Len() int {
	return len(operators.Matchers) + len(operators.Extractors)
}

// getExtractedValue takes array of extracted values if it only has one value
// then it is flattened and returned as a string else original type is returned
func getExtractedValue(values []string) any {
	if len(values) == 1 {
		return values[0]
	} else {
		return values
	}
}

// EvalBoolSlice evaluates a slice of bools using a logical AND
func EvalBoolSlice(slice []bool, isAnd bool) bool {
	if len(slice) == 0 {
		return false
	}

	result := slice[0]
	for _, b := range slice[1:] {
		if isAnd {
			result = result && b
		} else {
			result = result || b
		}
	}
	return result
}
