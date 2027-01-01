package operators

import (
	"encoding/json"
	"fmt"
	"io"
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
	// Per-element result events are grouped by element of one list, so
	// iterate-all extractors reading different parts have no correct
	// grouping: element i of one list is unrelated to element i of
	// another. Reject the combination instead of silently mixing the
	// lists into shared groups.
	iteratedPart := ""
	for _, extractor := range operators.Extractors {
		if err := extractor.CompileExtractors(); err != nil {
			return errors.Wrap(err, "could not compile extractor")
		}
		if !extractor.IterateAll {
			continue
		}
		if iteratedPart == "" {
			iteratedPart = extractor.Part
		} else if extractor.Part != iteratedPart {
			return fmt.Errorf("iterate-all extractors must all read the same part, found %q and %q: per-element events are grouped by element of a single list, so split different lists across separate requests", iteratedPart, extractor.Part)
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
	// SharedExtracts holds the values produced by extractors that did not
	// iterate, tracked by origin rather than by value: a shared value that
	// happens to equal an iterated group value still belongs on every
	// per-element event. It is nil when no non-iterated extractor produced
	// a value, in which case event building falls back to deriving the
	// shared values from OutputExtracts.
	SharedExtracts []string
	// iteratedPart is the part the iterated groups were built from, so a
	// second iterate-all extractor over a different part (rejected at
	// compile time, but Execute can be called uncompiled) cannot mix its
	// elements into the same groups.
	iteratedPart string
	outputUnique map[string]struct{}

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
	// Shared extracts merge by origin: each side contributes its own
	// non-iterated values, deriving them from the output list only for a
	// side that never tracked them. Both sides are read before either
	// output list or group list changes, so a value that only appears in
	// the other side's groups is never classified as shared here.
	var sharedExtracts []string
	if r.SharedExtracts != nil || result.SharedExtracts != nil {
		sharedExtracts = sliceutil.Dedupe(append(sharedExtractsOf(r), sharedExtractsOf(result)...))
	}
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
	if sharedExtracts != nil {
		r.SharedExtracts = sharedExtracts
	}
	// Groups from another result describe other responses, so they are
	// appended rather than zipped by element index the way the extractors
	// of a single Execute call are.
	r.IteratedExtracts = append(r.IteratedExtracts, result.IteratedExtracts...)
	if r.IteratedExtractorName == "" {
		r.IteratedExtractorName = result.IteratedExtractorName
	}
	if r.iteratedPart == "" {
		r.iteratedPart = result.iteratedPart
	}
	maps.Copy(r.PayloadValues, result.PayloadValues)
}

// sharedExtractsOf returns the non-iterated values of a result, deriving
// them from OutputExtracts for a result that never tracked them by origin.
func sharedExtractsOf(result *Result) []string {
	if result.SharedExtracts != nil {
		return slices.Clone(result.SharedExtracts)
	}
	inGroup := make(map[string]struct{})
	for _, group := range result.IteratedExtracts {
		for _, value := range group {
			inGroup[value] = struct{}{}
		}
	}
	var shared []string
	for _, value := range result.OutputExtracts {
		if _, ok := inGroup[value]; !ok {
			shared = append(shared, value)
		}
	}
	return shared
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

	// Snapshot the list each iterate-all operator reads before any extractor
	// runs. A named extractor writes its values back into data under its
	// name, so an extractor named after the part it reads would otherwise
	// replace the source list for every later iterate-all reader of that
	// part. The named values still land in data for the consumers that
	// expect them; only the iteration source is pinned here.
	sourceLists := make(map[string]partList)
	for _, extractor := range operators.Extractors {
		if extractor.IterateAll {
			if key, elements, ok := resolvePartList(data, extractor.Part); ok {
				sourceLists[extractor.Part] = partList{key: key, elements: elements}
			}
		}
	}
	for _, matcher := range operators.Matchers {
		if matcher.IterateAll {
			if _, done := sourceLists[matcher.Part]; !done {
				if key, elements, ok := resolvePartList(data, matcher.Part); ok {
					sourceLists[matcher.Part] = partList{key: key, elements: elements}
				}
			}
		}
	}

	// state variable to check if all extractors are internal
	var allInternalExtractors = true

	// Membership set for SharedExtracts, kept separate from outputUnique:
	// a shared value stays tracked even when an iterated group already
	// contains it, and scanning the slice per value is quadratic on
	// extractors that return many distinct values.
	sharedUnique := make(map[string]struct{})
	runExtractor := func(extractor *extractors.Extractor) {
		var extractorResults []string
		// Extractors return a set; iterate it in sorted order so the output,
		// the Extracts list and the dynamic values do not depend on Go's
		// random map iteration order from run to run.
		sortedMatches, iterated := extractSorted(data, extractor, extract, result, sourceLists)
		if !iterated && !extractor.Internal {
			for _, match := range sortedMatches {
				if _, ok := sharedUnique[match]; !ok {
					sharedUnique[match] = struct{}{}
					result.SharedExtracts = append(result.SharedExtracts, match)
				}
			}
		}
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
		if isMatch, matched := matchIterated(data, matcher, match, sourceLists); isMatch {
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
		if err := decoder.Decode(&elements); err != nil {
			return nil, false
		}
		// The whole string has to be the one array. Decoder.More reports
		// false for a trailing extra delimiter such as `[{...}]]`, so
		// require a second decode to hit end of input instead; trailing
		// whitespace still reaches EOF and stays accepted.
		var extra interface{}
		if err := decoder.Decode(&extra); err != io.EOF {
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

// partAliases lists the event keys a protocol may store a part under when
// the part name itself is absent from the event: network and headless read
// body from data, file and dns read body (and file reads data) from raw,
// http reads header from all_headers, and code/javascript read the default
// part from response. The exact part key wins whenever it is present, so
// an alias is only consulted for a part the protocol renamed.
func partAliases(part string) []string {
	switch part {
	case "":
		return []string{"body", "data", "raw", "response"}
	case "body":
		return []string{"data", "raw", "response"}
	case "all":
		return []string{"data", "raw"}
	case "resp":
		return []string{"data"}
	case "data":
		return []string{"raw"}
	case "header":
		return []string{"all_headers"}
	case "all_headers":
		return []string{"header"}
	}
	return nil
}

// partList is a list part resolved for iteration: the event key holding
// it and its elements.
type partList struct {
	key      string
	elements []interface{}
}

// lookupPartList returns the list an iterate-all operator reads, preferring
// the snapshot Execute took before extractors ran over whatever the part
// holds now.
func lookupPartList(data map[string]interface{}, part string, sourceLists map[string]partList) (string, []interface{}, bool) {
	if list, ok := sourceLists[part]; ok {
		return list.key, list.elements, true
	}
	return resolvePartList(data, part)
}

// resolvePartList finds the list an iterate-all operator reads, resolving
// protocol part aliases when the named part is absent from the event. It
// returns the event key holding the list, which is where each element is
// substituted so the protocol's own alias resolution reads the element.
func resolvePartList(data map[string]interface{}, part string) (string, []interface{}, bool) {
	if elements, ok := partElements(data, part); ok {
		return part, elements, true
	}
	if _, present := data[part]; present {
		// The part is there but is not a list; a same-named alias key
		// holding some other list is not what the operator named.
		return "", nil, false
	}
	for _, alias := range partAliases(part) {
		if elements, ok := partElements(data, alias); ok {
			return alias, elements, true
		}
	}
	return "", nil, false
}

// substitutePartElement puts element where the operator will read it: under
// the resolved event key and, when the operator named a different part,
// under that name too, so a protocol resolving either spelling sees the
// element. The returned function restores the event exactly, deleting a
// part key that was absent before.
func substitutePartElement(data map[string]interface{}, part, key string, element interface{}) func() {
	type saved struct {
		value   interface{}
		present bool
	}
	originals := make(map[string]saved, 2)
	for _, name := range []string{key, part} {
		if name == "" {
			continue
		}
		if _, done := originals[name]; done {
			continue
		}
		value, present := data[name]
		originals[name] = saved{value, present}
		data[name] = element
	}
	return func() {
		for name, original := range originals {
			if original.present {
				data[name] = original.value
			} else {
				delete(data, name)
			}
		}
	}
}

// corpusKind is how one list element is rendered for an operator.
type corpusKind int

const (
	// corpusRaw keeps the element itself, for DSL operators whose
	// expressions read its fields through the part variable.
	corpusRaw corpusKind = iota
	// corpusText renders the element as text for word, regex, binary and
	// xpath operators.
	corpusText
	// corpusJSON renders the element as one JSON document for a json
	// extractor.
	corpusJSON
)

// elementCorpus renders one list element for an operator that reads its
// part as text. A struct, map or slice element (a javascript module
// returning []ADObject, say) has no useful %v form for a word or regex
// operator, so it is marshalled to JSON, which is also the shape the json
// extractor's queries are written against. A plain string element is not
// a JSON document, so for a json extractor it is encoded as a JSON string
// unless it already holds a valid JSON document; text operators keep the
// plain string. Byte slices pass through as the bytes they are.
func elementCorpus(element interface{}, kind corpusKind) interface{} {
	if kind == corpusRaw {
		return normalizeRawElement(element)
	}
	switch value := element.(type) {
	case string:
		if kind == corpusJSON && !json.Valid([]byte(value)) {
			encoded, err := json.Marshal(value)
			if err == nil {
				return string(encoded)
			}
		}
		return value
	case []byte:
		if kind == corpusJSON && !json.Valid(value) {
			encoded, err := json.Marshal(string(value))
			if err == nil {
				return string(encoded)
			}
		}
		return value
	case nil:
		if kind == corpusJSON {
			return "null"
		}
		return element
	}
	encoded, err := json.Marshal(element)
	if err != nil {
		return element
	}
	return string(encoded)
}

// normalizeRawElement converts json.Number values in an element decoded
// from a JSON array part into plain numbers. The DSL evaluator cannot
// compare json.Number, so a numeric element would never match a numeric
// expression; text and JSON rendering keep the original number instead,
// which preserves its precision there. Structured elements are copied
// rather than mutated, so the source list keeps its decoded form.
func normalizeRawElement(element interface{}) interface{} {
	switch value := element.(type) {
	case json.Number:
		if integer, err := value.Int64(); err == nil {
			return integer
		}
		if float, err := value.Float64(); err == nil {
			return float
		}
		return element
	case map[string]interface{}:
		if value == nil {
			return element
		}
		normalized := make(map[string]interface{}, len(value))
		for key, item := range value {
			normalized[key] = normalizeRawElement(item)
		}
		return normalized
	case []interface{}:
		if value == nil {
			return element
		}
		normalized := make([]interface{}, len(value))
		for i, item := range value {
			normalized[i] = normalizeRawElement(item)
		}
		return normalized
	default:
		return element
	}
}

// extractorCorpusKind picks the element rendering for an extractor type.
func extractorCorpusKind(extractor *extractors.Extractor) corpusKind {
	switch extractor.GetType() {
	case extractors.JSONExtractor:
		return corpusJSON
	case extractors.DSLExtractor, extractors.KValExtractor, extractors.LLMExtractor:
		return corpusRaw
	default:
		return corpusText
	}
}

// extractSorted runs an extractor and returns its values in a stable order,
// reporting whether it iterated a list part. An iterate-all extractor over
// a list part runs once per element: the part is swapped for the element
// (rendered for the extractor type) so every protocol's extract function
// sees the same shape it sees for a scalar part, the per-element values
// are recorded on the result as groups for separate result events, and the
// original list is restored before returning. Values are de-duplicated
// across elements for the flat list, while each group keeps its own
// values even when another element produced the same one. An iterate-all
// extractor over a different part than the one the groups were built from
// runs once as a shared extractor instead of mixing two lists by index;
// Compile rejects that combination, this only guards uncompiled use.
func extractSorted(data map[string]interface{}, extractor *extractors.Extractor, extract ExtractFunc, result *Result, sourceLists map[string]partList) ([]string, bool) {
	if extractor.IterateAll && (result.iteratedPart == "" || result.iteratedPart == extractor.Part) {
		if key, elements, ok := lookupPartList(data, extractor.Part, sourceLists); ok {
			result.iteratedPart = extractor.Part
			for len(result.IteratedExtracts) < len(elements) {
				result.IteratedExtracts = append(result.IteratedExtracts, nil)
			}
			if result.IteratedExtractorName == "" {
				result.IteratedExtractorName = extractor.Name
			}

			var all []string
			seen := make(map[string]struct{})
			for i, element := range elements {
				restore := substitutePartElement(data, extractor.Part, key,
					elementCorpus(element, extractorCorpusKind(extractor)))
				group := sortedSet(extract(data, extractor))
				restore()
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
			return all, true
		}
	}
	return sortedSet(extract(data, extractor)), false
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
func matchIterated(data map[string]interface{}, matcher *matchers.Matcher, match MatchFunc, sourceLists map[string]partList) (bool, []string) {
	if matcher.IterateAll {
		if key, elements, ok := lookupPartList(data, matcher.Part, sourceLists); ok {
			kind := corpusText
			if matcher.GetType() == matchers.DSLMatcher {
				kind = corpusRaw
			}
			var matchedAll []string
			anyMatch := false
			for _, element := range elements {
				restore := substitutePartElement(data, matcher.Part, key, elementCorpus(element, kind))
				isMatch, matched := match(data, matcher)
				restore()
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
