package openapi

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const statusSchema = `"Status":{"type":"string","enum":["open","closed"]},`

// OpenAPI 3.0 ignores keywords next to a $ref, so a description or a default is
// added by wrapping the reference in allOf. The request used to be dropped when
// the reference was not an object.
func TestOpenAPIAllOfAroundNonObject(t *testing.T) {
	for name, tc := range map[string]struct {
		property string
		expected interface{}
	}{
		"enum":                   {`{"description":"d","allOf":[{"$ref":"#/components/schemas/Status"}]}`, "open"},
		"string":                 {`{"allOf":[{"type":"string","format":"email"}]}`, "email@example.com"},
		"integer":                {`{"allOf":[{"type":"integer","minimum":3}]}`, float64(3)},
		"array":                  {`{"allOf":[{"type":"array","items":{"type":"string"}}]}`, []interface{}{"string"}},
		"enum after its type":    {`{"allOf":[{"type":"string"},{"$ref":"#/components/schemas/Status"}]}`, "open"},
		"enum in a nested allOf": {`{"allOf":[{"type":"string"},{"allOf":[{"$ref":"#/components/schemas/Status"}]}]}`, "open"},
		"value that fits all":    {`{"allOf":[{"type":"integer"},{"type":"integer","minimum":5}]}`, float64(5)},
		"type next to the allOf": {`{"type":"string","allOf":[{"maxLength":10}]}`, "string"},
	} {
		t.Run(name, func(t *testing.T) {
			body := bodyOfTop(t, "3.0.0", statusSchema+`"Top":{"type":"object","properties":{"name":{"type":"string"},"value":`+tc.property+`}}`)
			require.Equal(t, map[string]interface{}{"name": "string", "value": tc.expected}, body)
		})
	}
}

// A member that only constrains the others, such as {required: [id]}, has no
// example of its own and used to drop the request.
func TestOpenAPIAllOfWithConstraintOnlyMember(t *testing.T) {
	base := `"Base":{"type":"object","properties":{"id":{"type":"string"}}},`
	for name, top := range map[string]string{
		"member":         `"Top":{"allOf":[{"$ref":"#/components/schemas/Base"},{"required":["id"]}]}`,
		"own properties": `"Top":{"type":"object","properties":{"id":{"type":"string"}},"allOf":[{"required":["id"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, map[string]interface{}{"id": "string"}, bodyOfTop(t, "3.0.0", base+top))
		})
	}
}

// No value is both an object and a string, so there is no request.
func TestOpenAPIAllOfWithConflictingTypesIsSkipped(t *testing.T) {
	require.Empty(t, parseRecursive(t, specWithSchemas(`"Top":{"type":"object","required":["value"],"properties":{"value":{"allOf":[{"type":"object"},{"type":"string"}]}}}`)))
}

// A schema without a type accepts any value. One such property or list item used
// to drop the request with all its other properties.
func TestOpenAPIUntypedPropertyKeepsRequest(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"name":{"type":"string"},"meta":{"title":"Meta"},"list":{"type":"array","items":{}}}}`)
	require.Equal(t, map[string]interface{}{"name": "string", "meta": "string", "list": []interface{}{"string"}}, body)
}

// A schema with only additionalProperties is a map. Without a sample entry its
// body is empty and has nothing to fuzz.
func TestOpenAPIAdditionalProperties(t *testing.T) {
	for name, tc := range map[string]struct {
		additional string
		expected   map[string]interface{}
	}{
		"typed":     {`{"type":"integer"}`, map[string]interface{}{"additionalPropertyName": float64(0)}},
		"untyped":   {`{}`, map[string]interface{}{"additionalPropertyName": "string"}},
		"recursive": {`{"$ref":"#/components/schemas/Top"}`, map[string]interface{}{}},
		"no example": {`{"type":"object","properties":{"v":{"allOf":[{"type":"object"},{"type":"string"}]}}}`,
			map[string]interface{}{}},
		"false": {`false`, map[string]interface{}{}},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.expected, bodyOfTop(t, "3.0.0", `"Top":{"type":"object","additionalProperties":`+tc.additional+`}`))
		})
	}
}

// An object that declares properties has values already, so it gets no sample entry.
func TestOpenAPIAdditionalPropertiesNextToProperties(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"id":{"type":"string"}},"additionalProperties":{"type":"string"}}`)
	require.Equal(t, map[string]interface{}{"id": "string"}, body)
}

// OpenAPI 3.1 const is the only allowed value and does not need a type, so it
// must not be taken for a schema that accepts any value.
func TestOpenAPIUntypedConst(t *testing.T) {
	body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"kind":{"const":"cat"}}}`)
	require.Equal(t, map[string]interface{}{"kind": "cat"}, body)
}

// An untyped schema with "not" does not accept every value, so there is no request.
func TestOpenAPIUntypedNotIsSkipped(t *testing.T) {
	require.Empty(t, parseRecursive(t, specWithSchemas(`"Top":{"type":"object","properties":{"value":{"not":{"type":"string"}}}}`)))
}

// Validating a value against an untyped recursive schema does not end, so two
// allOf members that share such a field must not have it validated.
func TestOpenAPIAllOfSharedUntypedRecursiveField(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Rule":{"properties":{"value":{},"and":{"$ref":"#/components/schemas/Rule"}}},
"A":{"type":"object","properties":{"rule":{"$ref":"#/components/schemas/Rule"}}},
"Top":{"allOf":[{"$ref":"#/components/schemas/A"},{"$ref":"#/components/schemas/A"}]}`)
	require.Equal(t, map[string]interface{}{"rule": map[string]interface{}{"value": "string"}}, body)
}

// A recursive schema with a type is validated, so its enum value is kept.
func TestOpenAPIAllOfSharedTypedRecursiveField(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Plain":{"type":"object","properties":{"kind":{"type":"string"}}},
"Node":{"type":"object","properties":{"kind":{"type":"string","enum":["leaf"]},"next":{"$ref":"#/components/schemas/Node"}}},
"Top":{"allOf":[{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Plain"}}},{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Node"}}}]}`)
	require.Equal(t, map[string]interface{}{"node": map[string]interface{}{"kind": "leaf"}}, body)
}
