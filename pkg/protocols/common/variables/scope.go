package variables

import (
	"reflect"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
)

// Scope contains values used while evaluating template variables.
//
// Data values are terminal values from runtime, options, constants, payloads,
// or protocol context. Template values are produced from the template variables
// section and may be re-rendered when later data becomes available.
type Scope struct {
	values  map[string]scopeValue
	options *dsl.EvalContext
}

type scopeValueKind uint8

const (
	scopeValueData scopeValueKind = iota
	scopeValueTemplate
)

type scopeValue struct {
	value interface{}
	kind  scopeValueKind
}

// NewScope creates an empty variable evaluation scope.
func NewScope() *Scope {
	return &Scope{values: make(map[string]scopeValue)}
}

// WithOptions binds this scope to the current scan's DSL context without
// adding template variables.
func (s *Scope) WithOptions(options *dsl.EvalContext) *Scope {
	s.options = options
	return s
}

// AddData adds terminal data values to the scope.
func (s *Scope) AddData(values ...map[string]interface{}) *Scope {
	if s == nil {
		return s
	}

	for _, valueMap := range values {
		for key, value := range valueMap {
			s.AddDataValue(key, value)
		}
	}

	return s
}

// AddDataValue adds one terminal data value to the scope.
func (s *Scope) AddDataValue(key string, value interface{}) *Scope {
	if s == nil {
		return s
	}

	s.values[key] = scopeValue{value: value, kind: scopeValueData}

	return s
}

// AddTemplate adds values produced from template variables.
func (s *Scope) AddTemplate(values map[string]interface{}) *Scope {
	if s == nil {
		return s
	}

	for key, value := range values {
		s.AddTemplateValue(key, value)
	}

	return s
}

// AddTemplateValue adds one value produced from template variables.
func (s *Scope) AddTemplateValue(key string, value interface{}) *Scope {
	if s == nil {
		return s
	}

	s.values[key] = scopeValue{value: value, kind: scopeValueTemplate}

	return s
}

func isUnchangedTemplateValue(key string, value interface{}, templateValues map[string]interface{}) bool {
	templateValue, ok := templateValues[key]
	return ok && reflect.DeepEqual(value, templateValue)
}

// OmitUnchangedTemplateValues returns values without keys whose value still
// matches the template-owned snapshot in templateValues.
func OmitUnchangedTemplateValues(values, templateValues map[string]interface{}) map[string]interface{} {
	if len(values) == 0 || len(templateValues) == 0 {
		return values
	}

	filtered := make(map[string]interface{}, len(values))
	for key, value := range values {
		if isUnchangedTemplateValue(key, value, templateValues) {
			continue
		}
		filtered[key] = value
	}

	return filtered
}

// AddDataIgnoringTemplate adds terminal data values to the scope, skipping keys
// whose value still matches the template-owned snapshot in templateValues when
// the scope's current entry is still template-owned.
func (s *Scope) AddDataIgnoringTemplate(values, templateValues map[string]interface{}) *Scope {
	if s == nil {
		return s
	}

	for key, value := range values {
		if isUnchangedTemplateValue(key, value, templateValues) {
			if existing, exists := s.values[key]; !exists || existing.kind == scopeValueTemplate {
				continue
			}
		}
		s.AddDataValue(key, value)
	}

	return s
}

// MarkTemplateIfUnchanged marks keys from values as template-owned unless the
// scope already holds a different data value for the same key (for example, an
// iterate-all expansion or runtime override in dynamicValues).
func (s *Scope) MarkTemplateIfUnchanged(values map[string]interface{}) *Scope {
	if s == nil {
		return s
	}

	for key, value := range values {
		if existing, ok := s.values[key]; ok && existing.kind == scopeValueData && !reflect.DeepEqual(existing.value, value) {
			continue
		}
		s.AddTemplateValue(key, value)
	}

	return s
}

// overriddenVariableKeys returns the keys the variables declare that the scope
// supplies as data.
func (s *Scope) overriddenVariableKeys(variables *Variable) map[string]struct{} {
	if s == nil {
		return nil
	}

	overridden := make(map[string]struct{})
	for key, value := range s.values {
		if value.kind != scopeValueData {
			continue
		}
		if _, ok := variables.Get(key); ok {
			overridden[key] = struct{}{}
		}
	}

	return overridden
}

// Values returns a plain value map for render evaluation.
func (s *Scope) Values() map[string]interface{} {
	if s == nil || len(s.values) == 0 {
		return nil
	}

	values := make(map[string]interface{}, len(s.values))
	for key, value := range s.values {
		values[key] = value.value
	}

	return values
}

func (s *Scope) clone() *Scope {
	if s == nil {
		return NewScope()
	}

	clone := NewScope().WithOptions(s.options)
	for key, value := range s.values {
		clone.values[key] = value
	}

	return clone
}

func (s *Scope) get(key string) (scopeValue, bool) {
	if s == nil {
		return scopeValue{}, false
	}

	value, ok := s.values[key]

	return value, ok
}
