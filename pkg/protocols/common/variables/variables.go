package variables

import (
	"regexp"
	"strings"

	"github.com/invopop/jsonschema"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dslmarkers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// fileHelperCall matches a file() DSL helper call, not substrings like "profile(".
var fileHelperCall = regexp.MustCompile(`\bfile\s*\(`)

// Variable is a key-value pair of strings that can be used
// throughout template.
type Variable struct {
	// LazyEval is used to evaluate variables lazily if it using any expression
	// or global variables.
	LazyEval bool `yaml:"-" json:"-"`
	// evalOrder lists the variables in the order their values can be
	// evaluated: a variable follows the variables its value reads, so a value
	// that names a variable written after it still resolves.
	evalOrder []string `yaml:"-" json:"-"`
	// staticValues holds the values of the variables that read nothing from the
	// scan. They are evaluated once, when the template is decoded, and reused
	// for every request. A variable that reads a runtime value, directly or
	// through another variable, is left out and evaluated per request.
	staticValues map[string]interface{} `yaml:"-" json:"-"`
	// readNames holds the names each variable value reads as written, before
	// eager decoding replaces them, so an evaluation can drop only the static
	// values whose inputs the scope replaces.
	readNames                       map[string][]string `yaml:"-" json:"-"`
	utils.InsertionOrderedStringMap `yaml:"-" json:"-"`
}

// Evaluation contains variable values and the subset produced from template
// variable text.
type Evaluation struct {
	Values         map[string]interface{}
	TemplateValues map[string]interface{}
	InteractURLs   []string

	// interactURLVars names the variable that produced each InteractURLs entry,
	// and variableReads records the names each variable value reads, so a
	// request can keep only the URLs of the variables it uses.
	interactURLVars []string
	variableReads   map[string][]string
	declared        map[string]struct{}
}

func (variables Variable) JSONSchema() *jsonschema.Schema {
	gotType := &jsonschema.Schema{
		Type:                 "object",
		Title:                "variables for the request",
		Description:          "Additional variables for the request",
		AdditionalProperties: &jsonschema.Schema{},
	}
	return gotType
}

func (variables *Variable) UnmarshalYAML(unmarshal func(interface{}) error) error {
	variables.InsertionOrderedStringMap = utils.InsertionOrderedStringMap{}
	if err := unmarshal(&variables.InsertionOrderedStringMap); err != nil {
		return err
	}

	// The order and the static values are worked out from the values as
	// written: the eager evaluation below replaces them, and a value that named
	// a variable written after it would keep the marker instead of the value.
	variables.evalOrder = variables.orderByReference()
	variables.staticValues = variables.evaluateStatic()
	variables.readNames = variables.collectReadNames()

	if variables.LazyEval || variables.checkForLazyEval() {
		return nil
	}

	evaluated := variables.Evaluate(map[string]interface{}{})

	for k, v := range evaluated {
		if original, ok := variables.Get(k); ok && keepUnresolvedValue(original, v) {
			continue
		}
		variables.setDecoded(k, v)
	}

	return nil
}

func (variables *Variable) UnmarshalJSON(data []byte) error {
	variables.InsertionOrderedStringMap = utils.InsertionOrderedStringMap{}
	if err := json.Unmarshal(data, &variables.InsertionOrderedStringMap); err != nil {
		return err
	}

	// The order and the static values are worked out from the values as
	// written: the eager evaluation below replaces them, and a value that named
	// a variable written after it would keep the marker instead of the value.
	variables.evalOrder = variables.orderByReference()
	variables.staticValues = variables.evaluateStatic()
	variables.readNames = variables.collectReadNames()

	if variables.LazyEval || variables.checkForLazyEval() {
		return nil
	}

	evaluated := variables.Evaluate(map[string]interface{}{})

	for k, v := range evaluated {
		if original, ok := variables.Get(k); ok && keepUnresolvedValue(original, v) {
			continue
		}
		variables.setDecoded(k, v)
	}

	return nil
}

// keepUnresolvedValue reports whether an eager evaluation still holds a complete
// marker, so the written value stays available for a later evaluation.
func keepUnresolvedValue(original, evaluated interface{}) bool {
	originalText := types.ToString(original)
	evaluatedText := types.ToString(evaluated)

	if !strings.Contains(evaluatedText, marker.ParenthesisOpen) ||
		!strings.Contains(evaluatedText, marker.ParenthesisClose) {
		return false
	}

	// A value without a helper reads its marker again from the written text, so
	// keep it for a later evaluation. A value with a helper stores the marker
	// the helper produced, unless the written value itself held that marker.
	if !expressions.CallsHelper(originalText) {
		return true
	}

	// A marker written inside a helper's string literal is replaced before the
	// helper runs. When it is still unresolved, keep the written helper so a
	// later evaluation reads the runtime value, even when the helper changed
	// the marker text.
	if dslmarkers.HasMarkers(originalText) {
		return true
	}

	found := false
	for start := 0; ; {
		open := strings.Index(evaluatedText[start:], marker.ParenthesisOpen)
		if open < 0 {
			return found
		}
		open += start

		closeOffset := strings.Index(evaluatedText[open+len(marker.ParenthesisOpen):], marker.ParenthesisClose)
		if closeOffset < 0 {
			return false
		}
		end := open + len(marker.ParenthesisOpen) + closeOffset + len(marker.ParenthesisClose)
		if !strings.Contains(originalText, evaluatedText[open:end]) {
			return false
		}

		found = true
		start = end
	}
}

// Evaluate returns a finished map of variables based on set values
func (variables *Variable) Evaluate(values map[string]interface{}) map[string]interface{} {
	return variables.EvaluateScope(NewScope().AddData(values)).Values
}

// EvaluateScope returns evaluated variables and records which returned values
// were produced from template variable text.
func (variables *Variable) EvaluateScope(scope *Scope) Evaluation {
	result := make(map[string]interface{}, variables.Len())
	templateValues := make(map[string]interface{}, variables.Len())
	combined := scope.clone()

	// A static value was worked out from the template's own values. When the
	// scope supplies data for a variable, a value that read that variable,
	// directly or through another variable, was worked out from a value the
	// request replaces, so only those static values are not used.
	overridden := scope.overriddenVariableKeys(variables)
	var staticValues map[string]interface{}
	if len(variables.staticValues) > 0 {
		staticValues = variables.keptStaticValues(overridden)
	}
	var reusableTemplateValues map[string]bool

	variables.ForEachInOrder(func(key string, value interface{}) {
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueData {
			result[key] = existingValue.value
			combined.AddDataValue(key, existingValue.value)

			return
		}

		// A value that reads nothing from the scan keeps the value it was given
		// when the template was decoded, so it cannot change from request to
		// request because another variable reads a runtime value.
		if staticValue, ok := staticValues[key]; ok {
			result[key] = staticValue
			templateValues[key] = staticValue
			combined.AddTemplateValue(key, staticValue)

			return
		}

		// A scope-held template value is reused when the variable reads only
		// declared variables and helpers, nothing it reads is overridden by data,
		// and the stored value has no marker left. Every other variable is
		// evaluated again, so a callback allocates per request.
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueTemplate {
			if reusableTemplateValues == nil {
				reusableTemplateValues = variables.reusableTemplateKeys(overridden)
			}
			if reusableTemplateValues[key] && !templateValueHasMarker(existingValue.value) {
				result[key] = existingValue.value
				templateValues[key] = existingValue.value
				combined.AddTemplateValue(key, existingValue.value)

				return
			}
		}

		if sliceValue, ok := value.([]interface{}); ok {
			sliceValue = evaluateSliceValue(sliceValue, combined.Values(), combined.options)
			result[key] = sliceValue
			templateValues[key] = sliceValue
			combined.AddTemplateValue(key, sliceValue)

			return
		}

		valueString := types.ToString(value)
		evaluated := evaluateVariableValueWithMap(valueString, combined.Values(), combined.options)
		result[key] = evaluated
		templateValues[key] = evaluated
		combined.AddTemplateValue(key, evaluated)
	})

	return Evaluation{Values: result, TemplateValues: templateValues}
}

// CloneWith returns a copy of the variables with the same entries, flags and
// recorded evaluation order. cloneValue is called for each entry so the caller
// can deep-copy the value it holds.
func (variables *Variable) CloneWith(cloneValue func(key string, value interface{}) interface{}) Variable {
	clone := Variable{LazyEval: variables.LazyEval}
	clone.InsertionOrderedStringMap = *utils.NewEmptyInsertionOrderedStringMap(variables.Len())

	variables.ForEach(func(key string, value interface{}) {
		clone.setDecoded(key, cloneValue(key, value))
	})

	clone.evalOrder = append([]string(nil), variables.evalOrder...)

	clone.staticValues = make(map[string]interface{}, len(variables.staticValues))
	for key, value := range variables.staticValues {
		clone.staticValues[key] = cloneValue(key, value)
	}

	if variables.readNames != nil {
		clone.readNames = make(map[string][]string, len(variables.readNames))
		for key, names := range variables.readNames {
			clone.readNames[key] = append([]string(nil), names...)
		}
	}

	return clone
}

// Set stores value under key.
//
// The static values were worked out from the values the template was decoded with,
// so a value set afterwards invalidates all of them: a variable that read the old
// value would otherwise keep the result it had then, and Evaluate would answer
// with a value that no longer matches what is stored.
func (variables *Variable) Set(key string, value interface{}) {
	variables.InsertionOrderedStringMap.Set(key, value)

	// The order and the static values were worked out from the values the
	// template was decoded with, so a value set afterwards retires both: the
	// order may no longer put a value after what it reads, and a variable that
	// read the old value would keep the result it had then. The order is rebuilt
	// for a value that was already there too, because the replacement can name a
	// variable the value it replaces did not read.
	variables.staticValues = nil
	variables.evalOrder = variables.orderByReference()
	variables.readNames = variables.collectReadNames()
}

// setDecoded stores a value the template itself was decoded with. The static
// values were worked out from exactly those values, so they still hold.
func (variables *Variable) setDecoded(key string, value interface{}) {
	variables.InsertionOrderedStringMap.Set(key, value)
}

// GetAll returns all variables as a map
func (variables *Variable) GetAll() map[string]interface{} {
	result := make(map[string]interface{}, variables.Len())
	variables.ForEach(func(key string, value interface{}) {
		result[key] = value
	})

	return result
}

// EvaluateWithInteractsh returns evaluation results of variables with interactsh
func (variables *Variable) EvaluateWithInteractsh(values map[string]interface{}, interact *interactsh.Client) (map[string]interface{}, []string) {
	evaluation := variables.EvaluateWithInteractshScope(NewScope().AddData(values), interact)
	return evaluation.Values, evaluation.InteractURLs
}

// EvaluateWithInteractshScope returns evaluated variables, source-level
// Interactsh URLs, and the subset of values produced from template variable
// text.
func (variables *Variable) EvaluateWithInteractshScope(scope *Scope, interact render.URLSource) Evaluation {
	result := make(map[string]interface{}, variables.Len())
	templateValues := make(map[string]interface{}, variables.Len())
	combined := scope.clone()

	// A static value was worked out from the template's own values, so only the
	// values that read a variable the scope supplies data for are not used.
	overridden := scope.overriddenVariableKeys(variables)
	var staticValues map[string]interface{}
	if len(variables.staticValues) > 0 {
		staticValues = variables.keptStaticValues(overridden)
	}
	var reusableTemplateValues map[string]bool

	var interactURLs []string
	var interactURLVars []string

	variables.ForEachInOrder(func(key string, value interface{}) {
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueData {
			result[key] = existingValue.value
			combined.AddDataValue(key, existingValue.value)

			return
		}

		// A value that reads nothing from the scan keeps the value it was given
		// when the template was decoded, so it cannot change from request to
		// request because another variable reads a runtime value.
		if staticValue, ok := staticValues[key]; ok {
			result[key] = staticValue
			templateValues[key] = staticValue
			combined.AddTemplateValue(key, staticValue)

			return
		}

		// A scope-held template value is reused when the variable reads only
		// declared variables and helpers, nothing it reads is overridden by data,
		// and the stored value has no marker left. Every other variable is
		// evaluated again, so a callback allocates per request.
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueTemplate {
			if reusableTemplateValues == nil {
				reusableTemplateValues = variables.reusableTemplateKeys(overridden)
			}
			if reusableTemplateValues[key] && !templateValueHasMarker(existingValue.value) {
				result[key] = existingValue.value
				templateValues[key] = existingValue.value
				combined.AddTemplateValue(key, existingValue.value)

				return
			}
		}

		if sliceValue, ok := value.([]interface{}); ok {
			before := len(interactURLs)
			sliceValue, interactURLs = evaluateSliceValueWithInteractsh(sliceValue, combined.Values(), interact, interactURLs, combined.options)
			interactURLVars = appendURLProducer(interactURLVars, key, len(interactURLs)-before)
			result[key] = sliceValue
			templateValues[key] = sliceValue
			combined.AddTemplateValue(key, sliceValue)

			return
		}

		valueString := types.ToString(value)
		before := len(interactURLs)
		evaluated, gotURLs := renderVariableValueWithInteractsh(valueString, combined.Values(), interact, interactURLs, combined.options)
		result[key] = evaluated
		templateValues[key] = evaluated
		combined.AddTemplateValue(key, evaluated)
		interactURLs = gotURLs
		interactURLVars = appendURLProducer(interactURLVars, key, len(interactURLs)-before)
	})

	evaluation := Evaluation{Values: result, TemplateValues: templateValues, InteractURLs: interactURLs}
	if len(interactURLs) > 0 {
		evaluation.interactURLVars = interactURLVars
		evaluation.variableReads = variables.valueReferences()
		evaluation.declared = variables.declaredNames()
	}

	return evaluation
}

// appendURLProducer records key as the producer of count Interactsh URLs.
func appendURLProducer(producers []string, key string, count int) []string {
	for range count {
		producers = append(producers, key)
	}

	return producers
}

// declaredNames returns the variable names the template declares.
func (variables *Variable) declaredNames() map[string]struct{} {
	names := make(map[string]struct{}, variables.Len())
	variables.ForEach(func(key string, _ interface{}) {
		names[key] = struct{}{}
	})

	return names
}

// InteractURLsFor returns the Interactsh URLs allocated to template variables
// that the supplied request texts read, directly or through other declared
// variables. URLs allocated to variables the request does not read are left
// out, so a block that does not use a callback variable does not wait for an
// interaction before delivering its result.
func (e Evaluation) InteractURLsFor(texts ...string) []string {
	if len(e.InteractURLs) == 0 {
		return e.InteractURLs
	}

	roots := make([]string, 0)
	for _, text := range texts {
		roots = append(roots, expressions.ReferencedNamesWithDeclared(text, e.declared)...)
	}

	return e.interactURLsFor(roots)
}

func (e Evaluation) interactURLsFor(roots []string) []string {
	if len(e.InteractURLs) == 0 {
		return e.InteractURLs
	}

	used := make(map[string]struct{}, len(roots))
	queue := make([]string, 0, len(roots))
	for _, name := range roots {
		if _, ok := e.declared[name]; !ok {
			continue
		}
		if _, seen := used[name]; seen {
			continue
		}
		used[name] = struct{}{}
		queue = append(queue, name)
	}

	for len(queue) > 0 {
		name := queue[len(queue)-1]
		queue = queue[:len(queue)-1]

		for _, read := range e.variableReads[name] {
			if _, ok := e.declared[read]; !ok {
				continue
			}
			if _, seen := used[read]; seen {
				continue
			}
			used[read] = struct{}{}
			queue = append(queue, read)
		}
	}

	if len(used) == 0 {
		return nil
	}

	kept := make([]string, 0, len(e.InteractURLs))
	for index, url := range e.InteractURLs {
		producer := ""
		if index < len(e.interactURLVars) {
			producer = e.interactURLVars[index]
		}
		if _, ok := used[producer]; ok {
			kept = append(kept, url)
		}
	}

	return kept
}

// evaluateVariableValue expression and returns final value.
//
// Deprecated: use evaluateVariableValueWithMap instead to avoid repeated map
// merging overhead.
func evaluateVariableValue(expression string, values, processing map[string]interface{}) string { // nolint
	finalMap := generators.MergeMaps(values, processing)
	result, err := render.Render(render.Input{
		Text:   expression,
		Values: finalMap,
	})
	if err != nil {
		return expression
	}

	return result.Text
}

// evaluateVariableValueWithMap evaluates an expression with a pre-merged map.
func evaluateVariableValueWithMap(expression string, combinedMap map[string]interface{}, options *dsl.EvalContext) string {
	result, err := render.Render(render.Input{
		Text:        expression,
		Values:      combinedMap,
		EvalContext: options,
	})
	if err != nil {
		return expression
	}

	return result.Text
}

// evaluateSliceValue evaluates each element of a variable slice with the values
// evaluated so far. Nested slices and maps are evaluated recursively and values
// that are not strings are kept as written.
func evaluateSliceValue(slice []interface{}, combinedMap map[string]interface{}, options *dsl.EvalContext) []interface{} {
	evaluated := make([]interface{}, len(slice))

	for i, item := range slice {
		evaluated[i] = evaluateValueWithMap(item, combinedMap, options)
	}

	return evaluated
}

// evaluateValueWithMap evaluates a value nested in a variable slice or map.
func evaluateValueWithMap(item interface{}, combinedMap map[string]interface{}, options *dsl.EvalContext) interface{} {
	switch typed := item.(type) {
	case string:
		return evaluateVariableValueWithMap(typed, combinedMap, options)
	case []interface{}:
		return evaluateSliceValue(typed, combinedMap, options)
	case map[interface{}]interface{}:
		evaluated := make(map[interface{}]interface{}, len(typed))
		for key, value := range typed {
			evaluated[key] = evaluateValueWithMap(value, combinedMap, options)
		}
		return evaluated
	case map[string]interface{}:
		evaluated := make(map[string]interface{}, len(typed))
		for key, value := range typed {
			evaluated[key] = evaluateValueWithMap(value, combinedMap, options)
		}
		return evaluated
	default:
		return item
	}
}

// evaluateSliceValueWithInteractsh evaluates each element of a variable slice
// and keeps the interactsh URLs produced by its string elements. Nested slices
// and maps are evaluated recursively.
func evaluateSliceValueWithInteractsh(slice []interface{}, combinedMap map[string]interface{}, interact render.URLSource, interactURLs []string, options *dsl.EvalContext) ([]interface{}, []string) {
	evaluated := make([]interface{}, len(slice))

	for i, item := range slice {
		evaluated[i], interactURLs = evaluateValueWithInteractsh(item, combinedMap, interact, interactURLs, options)
	}

	return evaluated, interactURLs
}

// evaluateValueWithInteractsh evaluates a value nested in a variable slice or map.
func evaluateValueWithInteractsh(item interface{}, combinedMap map[string]interface{}, interact render.URLSource, interactURLs []string, options *dsl.EvalContext) (interface{}, []string) {
	switch typed := item.(type) {
	case string:
		value, gotURLs := renderVariableValueWithInteractsh(typed, combinedMap, interact, interactURLs, options)
		return value, gotURLs
	case []interface{}:
		return evaluateSliceValueWithInteractsh(typed, combinedMap, interact, interactURLs, options)
	case map[interface{}]interface{}:
		evaluated := make(map[interface{}]interface{}, len(typed))
		for key, value := range typed {
			evaluated[key], interactURLs = evaluateValueWithInteractsh(value, combinedMap, interact, interactURLs, options)
		}
		return evaluated, interactURLs
	case map[string]interface{}:
		evaluated := make(map[string]interface{}, len(typed))
		for key, value := range typed {
			evaluated[key], interactURLs = evaluateValueWithInteractsh(value, combinedMap, interact, interactURLs, options)
		}
		return evaluated, interactURLs
	default:
		return item, interactURLs
	}
}

func renderVariableValueWithInteractsh(expression string, combinedMap map[string]interface{}, interact render.URLSource, interactURLs []string, options *dsl.EvalContext) (string, []string) {
	result, err := render.Render(render.Input{
		Text:         expression,
		Values:       combinedMap,
		EvalContext:  options,
		Interactsh:   interact,
		InteractURLs: interactURLs,
	})
	if err != nil {
		return result.Text, result.InteractURLs
	}

	return result.Text, result.InteractURLs
}

// ForEachInOrder visits the variables in the order their values can be
// evaluated. A variable added after the order was recorded leaves it
// incomplete, and the insertion order is used instead.
func (variables *Variable) ForEachInOrder(fn func(key string, value interface{})) {
	if len(variables.evalOrder) != variables.Len() {
		variables.ForEach(fn)

		return
	}

	for _, key := range variables.evalOrder {
		value, ok := variables.Get(key)
		if !ok {
			continue
		}

		fn(key, value)
	}
}

// evaluateStatic evaluates the variables that read nothing from the scan and
// keeps their values.
func (variables *Variable) evaluateStatic() map[string]interface{} {
	runtime := variables.runtimeDependent()

	static := make(map[string]interface{}, variables.Len())
	combined := NewScope()

	for _, key := range variables.evalOrder {
		if runtime[key] {
			continue
		}

		value, ok := variables.Get(key)
		if !ok {
			continue
		}

		if sliceValue, isSlice := value.([]interface{}); isSlice {
			sliceValue = evaluateSliceValue(sliceValue, combined.Values(), combined.options)
			static[key] = sliceValue
			combined.AddTemplateValue(key, sliceValue)

			continue
		}

		evaluated := evaluateVariableValueWithMap(types.ToString(value), combined.Values(), combined.options)
		static[key] = evaluated
		combined.AddTemplateValue(key, evaluated)
	}

	return static
}

// keptStaticValues returns the static values whose inputs the scope does not
// replace. A static value that reads an overridden variable, directly or
// through another variable, is left out so it is evaluated again.
func (variables *Variable) keptStaticValues(overridden map[string]struct{}) map[string]interface{} {
	if len(variables.staticValues) == 0 {
		return nil
	}

	if len(overridden) == 0 {
		return variables.staticValues
	}

	dirty := variables.dirtyFromData(overridden)
	kept := make(map[string]interface{}, len(variables.staticValues))
	for key, value := range variables.staticValues {
		if !dirty[key] {
			kept[key] = value
		}
	}

	return kept
}

// reusableTemplateKeys returns the variables whose scope-held template value
// can be used again: the variable reads only declared variables and helpers,
// directly or through another variable, and none of its inputs are supplied as
// data by the scope.
func (variables *Variable) reusableTemplateKeys(overridden map[string]struct{}) map[string]bool {
	local := variables.localTemplateReads()
	dirty := variables.dirtyFromData(overridden)
	reusable := make(map[string]bool, variables.Len())

	for key, localOnly := range local {
		if localOnly && !dirty[key] {
			reusable[key] = true
		}
	}

	return reusable
}

// localTemplateReads reports, for each variable, whether its value reads only
// declared variables and helpers, directly or through another variable.
func (variables *Variable) localTemplateReads() map[string]bool {
	references := variables.valueReferences()
	declared := make(map[string]struct{}, variables.Len())
	variables.ForEach(func(key string, _ interface{}) {
		declared[key] = struct{}{}
	})

	local := make(map[string]bool, len(references))
	for key, names := range references {
		local[key] = true
		for _, name := range names {
			if _, ok := declared[name]; ok {
				continue
			}
			if isTemplateExpressionReference(name) {
				continue
			}
			local[key] = false

			break
		}
	}

	for changed := true; changed; {
		changed = false
		for key, names := range references {
			if !local[key] {
				continue
			}
			for _, name := range names {
				if _, ok := declared[name]; !ok {
					continue
				}
				if !local[name] {
					local[key] = false
					changed = true

					break
				}
			}
		}
	}

	return local
}

// isTemplateExpressionReference reports whether a reference that is not a
// declared variable is an expression or helper call marker written in a value,
// rather than an undeclared runtime name such as interactsh-url or Host.
func isTemplateExpressionReference(name string) bool {
	if isPlainTemplateName(name) {
		return false
	}
	_, err := govaluate.NewEvaluableExpressionWithFunctions(name, dsl.HelperFunctions)

	return err == nil
}

// isPlainTemplateName reports whether a reference is written as a plain
// placeholder name rather than an expression or helper call.
func isPlainTemplateName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		switch char := name[index]; {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '_' || char == '-' || char == '.':
		default:
			return false
		}
	}

	return true
}

// templateValueHasMarker reports whether a stored template value still holds a
// template marker and therefore cannot be reused as a finished value.
func templateValueHasMarker(value interface{}) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(typed, marker.ParenthesisOpen) || strings.Contains(typed, marker.General)
	case []interface{}:
		for _, item := range typed {
			if templateValueHasMarker(item) {
				return true
			}
		}
	case map[string]interface{}:
		for key, item := range typed {
			if templateValueHasMarker(key) || templateValueHasMarker(item) {
				return true
			}
		}
	case map[interface{}]interface{}:
		for key, item := range typed {
			if templateValueHasMarker(key) || templateValueHasMarker(item) {
				return true
			}
		}
	}

	return false
}

// dirtyFromData reports which variables read, directly or through another
// variable, a key the scope supplies as data.
func (variables *Variable) dirtyFromData(data map[string]struct{}) map[string]bool {
	dirty := make(map[string]bool, variables.Len())
	if len(data) == 0 {
		return dirty
	}

	references := variables.valueReferences()
	for changed := true; changed; {
		changed = false

		for key, names := range references {
			if dirty[key] {
				continue
			}

			for _, name := range names {
				if _, ok := data[name]; ok || dirty[name] {
					dirty[key] = true
					changed = true

					break
				}
			}
		}
	}

	return dirty
}

// valueReferences returns the names each variable value reads as written.
func (variables *Variable) valueReferences() map[string][]string {
	if variables.readNames != nil {
		return variables.readNames
	}

	return variables.collectReadNames()
}

// collectReadNames records the names each variable value reads as written.
func (variables *Variable) collectReadNames() map[string][]string {
	names := make([]string, 0, variables.Len())
	values := make(map[string]string, variables.Len())

	variables.ForEach(func(key string, value interface{}) {
		names = append(names, key)
		if isDataValue(value) {
			values[key] = renderableText(value)

			return
		}

		values[key] = types.ToString(value)
	})

	declared := make(map[string]struct{}, len(names))
	for _, name := range names {
		declared[name] = struct{}{}
	}

	references := make(map[string][]string, len(names))
	for _, name := range names {
		seen := make(map[string]struct{})
		var reads []string

		for _, ref := range expressions.ReferencedNamesWithDeclared(values[name], declared) {
			if _, ok := seen[ref]; ok {
				continue
			}
			seen[ref] = struct{}{}
			reads = append(reads, ref)
		}

		for _, ref := range expressions.ReferencedNamesForValue(values[name], declared, name) {
			if _, ok := seen[ref]; ok {
				continue
			}
			seen[ref] = struct{}{}
			reads = append(reads, ref)
		}

		references[name] = reads
	}

	return references
}

// runtimeDependent reports, for each variable, whether its value reads anything
// that is not another variable: a runtime value from the scan, a payload, or a
// variable that reads one of those.
func (variables *Variable) runtimeDependent() map[string]bool {
	names := make([]string, 0, variables.Len())
	values := make(map[string]string, variables.Len())

	variables.ForEach(func(key string, value interface{}) {
		names = append(names, key)
		values[key] = types.ToString(value)
	})

	index := make(map[string]int, len(names))
	declared := make(map[string]struct{}, len(names))
	for i, name := range names {
		index[name] = i
		declared[name] = struct{}{}
	}

	reads := make([][]int, len(names))
	runtime := make([]bool, len(names))

	for i, name := range names {
		// A helper can read state that only exists while a scan runs, so a value
		// that calls one is never a fixed value. A value the marker scan could not
		// read to the end is treated the same way: the marker it stopped short of
		// may call one, and a value kept here is never evaluated again.
		analysis := expressions.AnalyzeValue(values[name])
		if analysis.CallsHelper || !analysis.Complete {
			runtime[i] = true
		}

		for _, reference := range expressions.ReferencedNamesForValue(values[name], declared, name) {
			j, ok := index[reference]
			if !ok {
				runtime[i] = true

				continue
			}

			if j != i {
				reads[i] = append(reads[i], j)
			}
		}
	}

	// A variable that reads one that depends on the scan depends on it too.
	for changed := true; changed; {
		changed = false

		for i := range names {
			if runtime[i] {
				continue
			}

			for _, j := range reads[i] {
				if runtime[j] {
					runtime[i] = true
					changed = true

					break
				}
			}
		}
	}

	result := make(map[string]bool, len(names))
	for i, name := range names {
		result[name] = runtime[i]
	}

	return result
}

// orderByReference returns the variable names in the order their values can be
// evaluated: a variable follows every variable its value reads, wherever it was
// written. Variables that read each other keep the order they were written in,
// so a cycle is left as it is instead of resolved.
func (variables *Variable) orderByReference() []string {
	names := make([]string, 0, variables.Len())
	values := make(map[string]string, variables.Len())
	arrayNodes := make([]bool, 0, variables.Len())

	variables.ForEach(func(key string, value interface{}) {
		names = append(names, key)

		// An array's elements are rendered as data, so a marker inside one
		// depends on the variables its string elements name. A map value is
		// rendered through types.ToString, which includes its keys too, so a
		// marker in a key is a dependency of the variable that holds it.
		if isDataValue(value) {
			values[key] = renderableText(value)
			arrayNodes = append(arrayNodes, true)

			return
		}

		values[key] = types.ToString(value)
		arrayNodes = append(arrayNodes, false)
	})

	index := make(map[string]int, len(names))
	declared := make(map[string]struct{}, len(names))
	for i, name := range names {
		index[name] = i
		declared[name] = struct{}{}
	}

	reads := make([][]int, len(names))
	selfEdges := make([][]int, len(names))
	for i, name := range names {
		for _, reference := range expressions.ReferencedNamesWithDeclared(values[name], declared) {
			if j, ok := index[reference]; ok && j != i {
				reads[i] = append(reads[i], j)
			}
		}

		// A marker whose whole text names the variable itself reads its operands
		// as an expression while its exact key is missing. Those edges are only
		// needed when no cycle blocks them, so they are dropped on a cycle fallback.
		for _, reference := range expressions.ReferencedNamesForValue(values[name], declared, name) {
			j, ok := index[reference]
			if !ok || j == i || containsIndex(reads[i], j) {
				continue
			}
			reads[i] = append(reads[i], j)
			selfEdges[i] = append(selfEdges[i], j)
		}
	}

	order := make([]string, 0, len(names))
	done := make([]bool, len(names))
	droppedArrayCycles := false
	droppedSelfEdges := false

	for len(order) < len(names) {
		progressed := false

		for i, name := range names {
			if done[i] || !readsResolved(reads[i], done) {
				continue
			}

			done[i] = true
			order = append(order, name)
			progressed = true
		}

		if progressed {
			continue
		}

		// What is left reads itself in a cycle. An edge from an array's contents
		// that is part of a cycle is dropped first: those contents are rendered
		// as data, while a value that reads the array can still resolve. An array
		// edge outside the cycle is kept so its dependency still orders it.
		if !droppedArrayCycles {
			droppedArrayCycles = true
			if dropCyclicArrayEdges(reads, arrayNodes) {
				continue
			}
		}

		// A self-named marker whose operands close a cycle is next: when the scope
		// supplies the exact key, the marker resolves by that key and does not
		// read its operands, so dropping those edges breaks the false cycle.
		if !droppedSelfEdges {
			droppedSelfEdges = true
			if dropEdges(reads, selfEdges) {
				continue
			}
		}

		// What is left reads itself in a cycle: keep the written order.
		for i, name := range names {
			if done[i] {
				continue
			}

			done[i] = true
			order = append(order, name)
		}
	}

	return order
}

// dropCyclicArrayEdges removes the array-content edges that close a cycle.
func dropCyclicArrayEdges(reads [][]int, arrayNodes []bool) bool {
	drops := make([][]int, len(reads))
	changed := false

	for i, targets := range reads {
		if !arrayNodes[i] {
			continue
		}
		for _, j := range targets {
			if readReaches(reads, j, i) {
				drops[i] = append(drops[i], j)
				changed = true
			}
		}
	}

	if !changed {
		return false
	}

	for i, targets := range drops {
		if len(targets) == 0 {
			continue
		}
		kept := make([]int, 0, len(reads[i]))
		for _, j := range reads[i] {
			if !containsIndex(targets, j) {
				kept = append(kept, j)
			}
		}
		reads[i] = kept
	}

	return changed
}

// readReaches reports whether target is reachable from start through reads.
func readReaches(reads [][]int, start, target int) bool {
	if start == target {
		return true
	}

	visited := make([]bool, len(reads))
	visited[start] = true
	stack := []int{start}

	for len(stack) > 0 {
		last := len(stack) - 1
		node := stack[last]
		stack = stack[:last]

		for _, next := range reads[node] {
			if next == target {
				return true
			}
			if !visited[next] {
				visited[next] = true
				stack = append(stack, next)
			}
		}
	}

	return false
}

// dropEdges removes the listed edges from reads and reports whether any went.
func dropEdges(reads, edges [][]int) bool {
	changed := false

	for i, targets := range edges {
		if len(targets) == 0 {
			continue
		}
		kept := make([]int, 0, len(reads[i]))
		for _, j := range reads[i] {
			if containsIndex(targets, j) {
				changed = true
				continue
			}
			kept = append(kept, j)
		}
		reads[i] = kept
	}

	return changed
}

func containsIndex(list []int, target int) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}

	return false
}

// readsResolved reports whether every variable a value reads has been evaluated.
func readsResolved(reads []int, done []bool) bool {
	for _, i := range reads {
		if !done[i] {
			return false
		}
	}

	return true
}

// checkForLazyEval checks if the variables have any lazy evaluation i.e any dsl function
// and sets the flag accordingly.
func (variables *Variable) checkForLazyEval() bool {
	var needsLazy bool

	variables.ForEach(func(key string, value interface{}) {
		if needsLazy {
			return
		}

		for _, v := range protocolutils.KnownVariables {
			if stringsutil.ContainsAny(types.ToString(value), v) {
				needsLazy = true
				return
			}
		}

		// this is a hotfix and not the best way to do it
		// will be refactored once we move scan state to scanContext (see: https://github.com/projectdiscovery/nuclei/issues/4631)
		if strings.Contains(types.ToString(value), "interactsh-url") {
			needsLazy = true
			return
		}

		// file() needs the per-template LoadHelperFile sandbox installed during
		// execution (TemplatePath / Options), so defer evaluation until then.
		if fileHelperCall.MatchString(types.ToString(value)) {
			needsLazy = true
			return
		}

		if hasUndefinedParams(types.ToString(value), variables) {
			needsLazy = true
			return
		}
	})

	variables.LazyEval = needsLazy

	return variables.LazyEval
}

// hasUndefinedParams checks if a variable value contains expressions that ref
// parameters not defined in the current variable scope, indicating it needs
// runtime context.
func hasUndefinedParams(value string, variables *Variable) bool {
	exprs := expressions.FindExpressions(value, marker.ParenthesisOpen, marker.ParenthesisClose, map[string]interface{}{})
	if len(exprs) == 0 {
		return false
	}

	definedVars := make(map[string]struct{})
	variables.ForEach(func(key string, _ interface{}) {
		definedVars[key] = struct{}{}
	})

	for _, expr := range exprs {
		compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expr, dsl.HelperFunctions)
		if err != nil {
			// NOTE(dwisiswant0): here, it might need runtime context.
			return true
		}

		vars := compiled.Vars()
		for _, paramName := range vars {
			// NOTE(dwisiswant0): also here, if it's not in our defined vars.
			if _, exists := definedVars[paramName]; !exists {
				return true
			}
		}
	}

	return false
}

// isDataValue reports whether a variable value is carried as data rather than
// rendered as text when it is evaluated. Both evaluation paths keep only a
// []interface{} as data; everything else, a map included, is rendered through
// types.ToString, so a marker inside it is a dependency of this variable.
func isDataValue(value interface{}) bool {
	if value == nil {
		return false
	}

	_, ok := value.([]interface{})

	return ok
}

// renderableText returns the text a value is rendered from. A string renders as
// itself; the elements of an array and the values of a map render too, so their
// text is joined in.
func renderableText(value interface{}) string {
	switch typed := value.(type) {
	case []interface{}:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, renderableText(item))
		}

		return strings.Join(parts, " ")
	case map[interface{}]interface{}:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, renderableText(item))
		}

		return strings.Join(parts, " ")
	case map[string]interface{}:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, renderableText(item))
		}

		return strings.Join(parts, " ")
	default:
		return types.ToString(value)
	}
}
