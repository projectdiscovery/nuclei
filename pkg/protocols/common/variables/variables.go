package variables

import (
	"reflect"
	"strings"

	"github.com/invopop/jsonschema"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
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

// Variable is a key-value pair of strings that can be used
// throughout template.
type Variable struct {
	// LazyEval is used to evaluate variables lazily if it using any expression
	// or global variables.
	LazyEval bool `yaml:"-" json:"-"`
	// evalOrder lists the variables in the order their values can be
	// evaluated: a variable follows the variables its value reads, so a value
	// that names a variable written after it still resolves.
	evalOrder                       []string `yaml:"-" json:"-"`
	utils.InsertionOrderedStringMap `yaml:"-" json:"-"`
}

// Evaluation contains variable values and the subset produced from template
// variable text.
type Evaluation struct {
	Values         map[string]interface{}
	TemplateValues map[string]interface{}
	InteractURLs   []string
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

	// The order is worked out from the values as written: the eager evaluation
	// below replaces them, and a value that named a variable written after it
	// would keep the marker instead of the value.
	variables.evalOrder = variables.orderByReference()

	if variables.LazyEval || variables.checkForLazyEval() {
		return nil
	}

	evaluated := variables.Evaluate(map[string]interface{}{})

	for k, v := range evaluated {
		variables.Set(k, v)
	}

	return nil
}

func (variables *Variable) UnmarshalJSON(data []byte) error {
	variables.InsertionOrderedStringMap = utils.InsertionOrderedStringMap{}
	if err := json.Unmarshal(data, &variables.InsertionOrderedStringMap); err != nil {
		return err
	}

	// The order is worked out from the values as written: the eager evaluation
	// below replaces them, and a value that named a variable written after it
	// would keep the marker instead of the value.
	variables.evalOrder = variables.orderByReference()

	if variables.LazyEval || variables.checkForLazyEval() {
		return nil
	}

	evaluated := variables.Evaluate(map[string]interface{}{})

	for k, v := range evaluated {
		variables.Set(k, v)
	}

	return nil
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

	variables.ForEachInOrder(func(key string, value interface{}) {
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueData {
			result[key] = existingValue.value
			combined.AddDataValue(key, existingValue.value)

			return
		}

		if sliceValue, ok := value.([]interface{}); ok {
			// slices cannot be evaluated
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
		clone.Set(key, cloneValue(key, value))
	})

	clone.evalOrder = append([]string(nil), variables.evalOrder...)

	return clone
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

	var interactURLs []string

	variables.ForEachInOrder(func(key string, value interface{}) {
		if existingValue, ok := combined.get(key); ok && existingValue.kind == scopeValueData {
			result[key] = existingValue.value
			combined.AddDataValue(key, existingValue.value)

			return
		}

		if sliceValue, ok := value.([]interface{}); ok {
			// slices cannot be evaluated
			result[key] = sliceValue
			templateValues[key] = sliceValue
			combined.AddTemplateValue(key, sliceValue)

			return
		}

		valueString := types.ToString(value)
		evaluated, gotURLs := renderVariableValueWithInteractsh(valueString, combined.Values(), interact, interactURLs, combined.options)
		result[key] = evaluated
		templateValues[key] = evaluated
		combined.AddTemplateValue(key, evaluated)
		interactURLs = gotURLs
	})

	return Evaluation{Values: result, TemplateValues: templateValues, InteractURLs: interactURLs}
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
func evaluateVariableValueWithMap(expression string, combinedMap map[string]interface{}, options *types.Options) string {
	result, err := render.Render(render.Input{
		Text:    expression,
		Values:  combinedMap,
		Options: options,
	})
	if err != nil {
		return expression
	}

	return result.Text
}

func renderVariableValueWithInteractsh(expression string, combinedMap map[string]interface{}, interact render.URLSource, interactURLs []string, options *types.Options) (string, []string) {
	result, err := render.Render(render.Input{
		Text:         expression,
		Values:       combinedMap,
		Options:      options,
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

// orderByReference returns the variable names in the order their values can be
// evaluated: a variable follows every variable its value reads, wherever it was
// written. Variables that read each other keep the order they were written in,
// so a cycle is left as it is instead of resolved.
func (variables *Variable) orderByReference() []string {
	names := make([]string, 0, variables.Len())
	values := make(map[string]string, variables.Len())

	variables.ForEach(func(key string, value interface{}) {
		names = append(names, key)

		// An array or a map is carried as data: its contents are not rendered
		// when the variable is evaluated, so a marker inside one is not a
		// dependency of this variable and must not reorder it.
		if isDataValue(value) {
			values[key] = ""

			return
		}

		values[key] = types.ToString(value)
	})

	index := make(map[string]int, len(names))
	declared := make(map[string]struct{}, len(names))
	for i, name := range names {
		index[name] = i
		declared[name] = struct{}{}
	}

	reads := make([][]int, len(names))
	for i, name := range names {
		for _, reference := range expressions.ReferencedNamesForValue(values[name], declared, name) {
			if j, ok := index[reference]; ok && j != i {
				reads[i] = append(reads[i], j)
			}
		}
	}

	order := make([]string, 0, len(names))
	done := make([]bool, len(names))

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
// rendered as text when it is evaluated.
func isDataValue(value interface{}) bool {
	if value == nil {
		return false
	}

	switch reflect.ValueOf(value).Kind() {
	case reflect.Slice, reflect.Array, reflect.Map:
		return true
	default:
		return false
	}
}
