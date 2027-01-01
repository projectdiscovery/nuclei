package openapi

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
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
		"enum":                    {`{"description":"d","allOf":[{"$ref":"#/components/schemas/Status"}]}`, "open"},
		"string":                  {`{"allOf":[{"type":"string","format":"email"}]}`, "email@example.com"},
		"integer":                 {`{"allOf":[{"type":"integer","minimum":3}]}`, float64(3)},
		"array":                   {`{"allOf":[{"type":"array","items":{"type":"string"}}]}`, []interface{}{"string"}},
		"enum after its type":     {`{"allOf":[{"type":"string"},{"$ref":"#/components/schemas/Status"}]}`, "open"},
		"enum in a nested allOf":  {`{"allOf":[{"type":"string"},{"allOf":[{"$ref":"#/components/schemas/Status"}]}]}`, "open"},
		"value that fits all":     {`{"allOf":[{"type":"integer"},{"type":"integer","minimum":5}]}`, float64(5)},
		"type next to the allOf":  {`{"type":"string","allOf":[{"maxLength":10}]}`, "string"},
		"length in a member":      {`{"type":"string","allOf":[{"minLength":10}]}`, "stringstring"},
		"length next to it":       {`{"type":"string","minLength":10,"allOf":[{"type":"string"}]}`, "stringstring"},
		"bounds in two members":   {`{"allOf":[{"type":"number","minimum":3},{"type":"integer","maximum":4,"exclusiveMaximum":true}]}`, float64(3)},
		"minimum":                 {`{"type":"integer","allOf":[{"minimum":3},{"minimum":2}]}`, float64(3)},
		"exclusive minimum":       {`{"type":"integer","allOf":[{"minimum":3},{"minimum":3,"exclusiveMinimum":true}]}`, float64(4)},
		"maximum":                 {`{"type":"integer","allOf":[{"maximum":-3},{"maximum":-2}]}`, float64(-3)},
		"exclusive maximum":       {`{"type":"integer","allOf":[{"maximum":-3},{"maximum":-3,"exclusiveMaximum":true}]}`, float64(-4)},
		"multipleOf":              {`{"type":"integer","minimum":4,"allOf":[{"multipleOf":5}]}`, float64(5)},
		"two multipleOf":          {`{"allOf":[{"type":"integer","minimum":1,"multipleOf":4},{"multipleOf":6}]}`, float64(12)},
		"three multipleOf":        {`{"type":"integer","minimum":1,"multipleOf":4,"allOf":[{"multipleOf":6},{"allOf":[{"multipleOf":10}]}]}`, float64(60)},
		"format in a member":      {`{"allOf":[{"type":"string","maxLength":100},{"format":"email"}]}`, "email@example.com"},
		"format next to it":       {`{"type":"string","format":"uuid","allOf":[{"type":"string"}]}`, "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"},
		"example in a member":     {`{"allOf":[{"type":"string","example":"abc"},{"format":"email"}]}`, "abc"},
		"pattern":                 {`{"type":"string","minLength":10,"allOf":[{"type":"string","pattern":"^[A-Z]+$"}]}`, "stringstring"},
		"pattern Go cannot use":   {`{"allOf":[{"enum":["long","ok"]},{"maxLength":2,"pattern":"^(?=o)"}]}`, "ok"},
		"pattern under not":       {`{"allOf":[{"type":"string","enum":["ok"]},{"not":{"pattern":"^bad$"}}]}`, "ok"},
		"nullable enums":          {`{"allOf":[{"type":"string","nullable":true,"enum":["a",null]},{"type":"integer","nullable":true,"enum":[1,null]}]}`, nil},
		"nullable types":          {`{"allOf":[{"type":"string","nullable":true},{"type":"integer","nullable":true}]}`, nil},
		"second alternative":      {`{"allOf":[{"type":"object","properties":{"a":{"type":"string"}}},{"anyOf":[{"type":"string"},{"type":"object"}]}]}`, map[string]interface{}{"a": "string"}},
		"first alternative":       {`{"allOf":[{"anyOf":[{"type":"object"},{"type":"string"}]},{"type":"string"}]}`, "string"},
		"alternative left by not": {`{"allOf":[{"anyOf":[{"type":"object"},{"type":"string"}]},{"type":"string"},{"not":{"type":"object"}}]}`, "string"},
		"not all required":        {`{"allOf":[{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}},{"not":{"required":["a","b"]}}]}`, map[string]interface{}{"a": "string", "b": "string"}},
		"items in a member":       {`{"type":"array","allOf":[{"items":{"type":"string"}},{"minItems":2}]}`, []interface{}{"string", "string"}},
		"second enum value":       {`{"allOf":[{"enum":["long","ok"]},{"maxLength":2}]}`, "ok"},
		"second own enum value":   {`{"enum":["long","ok"],"allOf":[{"maxLength":2}]}`, "ok"},
		"no type at all":          {`{"allOf":[{"maxLength":2}]}`, "st"},
		// a value that breaks only its own schema is still the best one there is
		"enum of another type":      {`{"allOf":[{"type":"string","enum":[1,2]}]}`, float64(1)},
		"enum of another type next": {`{"type":"string","allOf":[{"type":"string","enum":[1,2]}]}`, float64(1)},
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

// Bounds that no number or array fits leave the other types.
func TestOpenAPIAllOfWithImpossibleType(t *testing.T) {
	for property, expected := range map[string]interface{}{
		`{"type":["number","string"],"allOf":[{"enum":["ok"]},{"minimum":10},{"maximum":0}]}`:           "ok",
		`{"type":["array","object"],"items":{"type":"string"},"allOf":[{"minItems":3},{"maxItems":0}]}`: map[string]interface{}{},
		`{"type":["number","string"],"allOf":[{"minimum":10},{"maximum":0}]}`:                           "string",
		`{"type":["integer","null"],"allOf":[{"minimum":10},{"maximum":0}]}`:                            nil,
		`{"type":["integer","string"],"allOf":[{"exclusiveMinimum":3},{"exclusiveMaximum":4}]}`:         "string",
		`{"type":["number","string"],"allOf":[{"exclusiveMinimum":3},{"exclusiveMaximum":4}]}`:          3.5,
	} {
		body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"value":`+property+`}}`)
		require.Equal(t, map[string]interface{}{"value": expected}, body, property)
	}
}

// Contradicting sizes are found before the array is built.
func TestOpenAPIAllOfWithImpossibleSizeBuildsNothing(t *testing.T) {
	size, most := uint64(1_000_000), uint64(0)
	for _, typ := range []*openapi3.Types{nil, {"array"}} {
		schema := &openapi3.Schema{
			Type:  typ,
			Items: openapi3.NewSchemaRef("", openapi3.NewStringSchema()),
			AllOf: openapi3.SchemaRefs{{Value: &openapi3.Schema{MinItems: size}}, {Value: &openapi3.Schema{MaxItems: &most}}},
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := generateExampleFromSchema(schema)
		runtime.ReadMemStats(&after)
		require.Error(t, err)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
	}
}

// OpenAPI 3.1 writes an exclusive bound as a number.
func TestOpenAPIAllOfNumericExclusiveBounds(t *testing.T) {
	for property, expected := range map[string]float64{
		`{"type":["integer","null"],"allOf":[{"exclusiveMinimum":3},{"exclusiveMinimum":2}]}`:   4,
		`{"type":["integer","null"],"allOf":[{"exclusiveMaximum":-3},{"exclusiveMaximum":-2}]}`: -4,
	} {
		body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"value":`+property+`}}`)
		require.Equal(t, map[string]interface{}{"value": expected}, body)
	}
}

// A read-only property is left out of requests also when it is required, and an
// example without it still fits its schema.
func TestOpenAPIAllOfWithRequiredReadOnlyProperty(t *testing.T) {
	item := `"Item":{"type":"object","required":["id","name"],"properties":{"id":{"type":"string","readOnly":true},"name":{"type":"string"}}},`
	body := bodyOfTop(t, "3.0.0", item+`"Items":{"type":"array","items":{"$ref":"#/components/schemas/Item"}},
"Top":{"type":"object","properties":{"list":{"minItems":2,"allOf":[{"$ref":"#/components/schemas/Items"}]}}}`)
	name := map[string]interface{}{"name": "string"}
	require.Equal(t, map[string]interface{}{"list": []interface{}{name, name}}, body)

	body = bodyOfTop(t, "3.0.0", item+`"Top":{"allOf":[{"type":"object","properties":{"owner":{"description":"the owner"}}},{"type":"object","properties":{"owner":{"$ref":"#/components/schemas/Item"}}}]}`)
	require.Equal(t, map[string]interface{}{"owner": name}, body)
}

// No value fits all members, so there is no request.
func TestOpenAPIAllOfWithoutCommonValueIsSkipped(t *testing.T) {
	for name, property := range map[string]string{
		"object and string":        `{"allOf":[{"type":"object"},{"type":"string"}]}`,
		"integer and string":       `{"allOf":[{"type":"integer"},{"type":"string"}]}`,
		"own type and member type": `{"type":"integer","allOf":[{"type":"string"}]}`,
		"two enums":                `{"allOf":[{"enum":["a"]},{"enum":["b"]}]}`,
		"two const values":         `{"allOf":[{"const":"a"},{"const":"b"}]}`,
		"enum that is too long":    `{"allOf":[{"enum":["long"]},{"maxLength":2}]}`,
		"object and false":         `{"allOf":[{"type":"object"},false]}`,
		"object and not object":    `{"allOf":[{"type":"object"},{"not":{"type":"object"}}]}`,
		"numeric bounds":           `{"allOf":[{"type":"integer","minimum":10},{"type":"integer","maximum":0}]}`,
		"length":                   `{"type":"string","allOf":[{"minLength":9},{"maxLength":2}]}`,
		"number of items":          `{"type":"array","items":{"type":"string"},"allOf":[{"minItems":3},{"maxItems":2}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			spec := specWithSchemas(`"Top":{"type":"object","properties":{"value":` + property + `}}`)
			require.Empty(t, parseRecursive(t, strings.Replace(spec, "3.0.0", "3.1.0", 1)))
		})
	}
}

// Alternatives that only list required properties constrain the object they are
// in. An object that fits more than one is invalid for oneOf.
func TestOpenAPIAlternativesWithOnlyRequired(t *testing.T) {
	for keyword, expected := range map[string]map[string]interface{}{
		"anyOf": {"a": "string", "b": float64(0)},
		"oneOf": {"a": "string"},
	} {
		for _, typ := range []string{`"type":"object",`, ``} {
			body := bodyOfTop(t, "3.0.0", `"Top":{`+typ+`"properties":{"a":{"type":"string"},"b":{"type":"integer"}},"`+keyword+`":[{"required":["a"]},{"required":["b"]}]}`)
			require.Equal(t, expected, body, keyword+typ)
		}
	}
}

// The alternatives can also be a member of an allOf. The object must fit exactly
// one of them and keep what the other members require.
func TestOpenAPIAllOfWithRequiredAlternatives(t *testing.T) {
	alternatives := `"oneOf":[{"required":["a"]},{"required":["b"]}]`
	properties := `"properties":{"a":{"type":"string"},"b":{"type":"integer"},"c":{"type":"string"},"d":{"type":"string"}}`
	for schema, expected := range map[string]map[string]interface{}{
		`{"allOf":[{"type":"object",` + properties + `},{` + alternatives + `}]}`:                                                     {"a": "string", "c": "string", "d": "string"},
		`{"allOf":[{"type":"object",` + properties + `},{"type":"object",` + alternatives + `}]}`:                                     {"a": "string", "c": "string", "d": "string"},
		`{"type":"object",` + properties + `,"allOf":[{` + alternatives + `}]}`:                                                       {"a": "string", "c": "string", "d": "string"},
		`{"allOf":[{"type":"object","required":["b","c"],` + properties + `},{"oneOf":[{"required":["b"]},{"required":["a","c"]}]}]}`: {"b": float64(0), "c": "string", "d": "string"},
		`{"allOf":[{"type":"object",` + properties + `},{` + alternatives + `},{"minProperties":4}]}`:                                 {"a": "string", "b": float64(0), "c": "string", "d": "string"},
		`{"allOf":[{"type":"object","required":["b"],` + properties + `},{` + alternatives + `}]}`:                                    {"b": float64(0), "c": "string", "d": "string"},
		`{"allOf":[{"type":"object",` + properties + `},{` + alternatives + `},{"oneOf":[{"required":["c"]},{"required":["d"]}]}]}`:   {"a": "string", "c": "string"},
	} {
		require.Equal(t, expected, bodyOfTop(t, "3.0.0", `"Top":`+schema), schema)
	}
}

// The example of a format must respect the length as well.
func TestOpenAPIFormatWithLength(t *testing.T) {
	for property, expected := range map[string]string{
		`{"format":"email","maxLength":8}`:                      "a@b.co",
		`{"type":"string","format":"date-time","maxLength":20}`: "2018-07-23T22:58:00Z",
		`{"type":"string","format":"uuid","maxLength":32}`:      "f81d4fae7dec11d0a76500a0c91e6bf6",
		`{"type":"string","format":"password","minLength":12}`:  "stringstring",
		`{"type":"string","format":"email","maxLength":3}`:      "str",
	} {
		body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"value":`+property+`}}`)
		require.Equal(t, map[string]interface{}{"value": expected}, body)
	}
}

// A schema without a type accepts any value. One such property or list item used
// to drop the request with all its other properties.
func TestOpenAPIUntypedPropertyKeepsRequest(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"name":{"type":"string"},"meta":{"title":"Meta"},"code":{"maxLength":2},"map":{"additionalProperties":{"type":"integer"}},"list":{"type":"array","items":{}}}}`)
	require.Equal(t, map[string]interface{}{"name": "string", "meta": "string", "code": "st", "map": map[string]interface{}{"additionalPropertyName": float64(0)}, "list": []interface{}{"string"}}, body)
}

// A schema with only additionalProperties is a map. Without a sample entry its
// body is empty and has nothing to fuzz.
func TestOpenAPIAdditionalProperties(t *testing.T) {
	for name, tc := range map[string]struct {
		additional string
		expected   map[string]interface{}
	}{
		"typed":   {`{"type":"integer"}`, map[string]interface{}{"additionalPropertyName": float64(0)}},
		"untyped": {`{}`, map[string]interface{}{"additionalPropertyName": "string"}},
		"required read-only": {`{"type":"object","required":["id"],"properties":{"id":{"type":"string","readOnly":true},"name":{"type":"string"}}}`,
			map[string]interface{}{"additionalPropertyName": map[string]interface{}{"name": "string"}}},
		"overlapping oneOf": {`{"oneOf":[{"type":"number"},{"type":"integer"}]}`, map[string]interface{}{"additionalPropertyName": float64(0)}},
		"recursive":         {`{"$ref":"#/components/schemas/Top"}`, map[string]interface{}{}},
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

// A map can be declared next to allOf, but a member may not allow its entry.
func TestOpenAPIAdditionalPropertiesNextToAllOf(t *testing.T) {
	for member, expected := range map[string]map[string]interface{}{
		`{"type":"object"}`: {"additionalPropertyName": "string"},
		`{"type":"object","additionalProperties":false}`: {},
	} {
		body := bodyOfTop(t, "3.0.0", `"Top":{"allOf":[`+member+`],"additionalProperties":{"type":"string"}}`)
		require.Equal(t, expected, body)
	}
}

// The entry of a map is left out if the schema it is combined with forbids it.
func TestOpenAPIAdditionalPropertiesInCombinedSchema(t *testing.T) {
	entries, id := `{"type":"object","additionalProperties":{"type":"integer"}}`, `"type":"object","properties":{"id":{"type":"integer"}}`
	without := map[string]interface{}{"id": float64(0)}
	for schema, expected := range map[string]map[string]interface{}{
		`{"allOf":[` + entries + `,{` + id + `}]}`:                              {"id": float64(0), "additionalPropertyName": float64(0)},
		`{"allOf":[` + entries + `,{` + id + `,"additionalProperties":false}]}`: without,
		`{"allOf":[` + entries + `,{` + id + `},{"maxProperties":1}]}`:          without,
		`{` + id + `,"additionalProperties":false,"allOf":[` + entries + `]}`:   without,
		`{` + id + `,"additionalProperties":false,"anyOf":[` + entries + `]}`:   without,
	} {
		require.Equal(t, expected, bodyOfTop(t, "3.0.0", `"Top":`+schema), schema)
	}
}

// A property that is declared or required under the name of the sample entry is
// not a sample, so it stays even if that leaves the object over maxProperties.
func TestOpenAPIPropertyNamedLikeSampleEntry(t *testing.T) {
	declared := `"type":"object","properties":{"additionalPropertyName":{"type":"integer"},"id":{"type":"integer"}}`
	entries, id := `{"type":"object","additionalProperties":{"type":"integer"}}`, `{"type":"object","properties":{"id":{"type":"integer"}}}`
	both := map[string]interface{}{"additionalPropertyName": float64(0), "id": float64(0)}
	for schema, expected := range map[string]map[string]interface{}{
		`{"allOf":[{` + declared + `,"required":["additionalPropertyName"]},{"type":"object","maxProperties":1}]}`: both,
		`{"allOf":[{` + declared + `},{"type":"object","maxProperties":1}]}`:                                       both,
		`{"allOf":[{"oneOf":[{` + declared + `}]},{"type":"object","maxProperties":1}]}`:                           both,
		`{"allOf":[{"anyOf":[{` + declared + `}]},{"type":"object","maxProperties":1}]}`:                           both,
		`{` + declared + `,"maxProperties":1,"allOf":[{"type":"object"}]}`:                                         both,
		`{"allOf":[` + entries + `,` + id + `,{"required":["additionalPropertyName"]},{"maxProperties":1}]}`:       both,
		// a read-only property is not sent, so this one is the sample entry
		`{"allOf":[` + entries + `,` + id + `,{"properties":{"additionalPropertyName":{"readOnly":true}}},{"maxProperties":1}]}`: {"id": float64(0)},
	} {
		require.Equal(t, expected, bodyOfTop(t, "3.0.0", `"Top":`+schema), schema)
	}
}

// The result must be a multiple of both, unless a float64 cannot hold it or one
// of them is a fraction. Then the first one is kept.
func TestOpenAPICommonMultiple(t *testing.T) {
	for _, tc := range []struct{ a, b, expected float64 }{
		{4, 6, 12},
		{6, 3, 6},
		{5, 5, 5},
		{1.5, 2, 1.5},
		{2, 1.5, 2},
		{4, 0, 4},
		{1 << 52, 2, 1 << 52},
		{1<<53 - 1, 1<<53 - 2, 1<<53 - 1},
		{1e300, 2, 1e300},
	} {
		require.Equal(t, tc.expected, *commonMultiple(&tc.a, &tc.b), "%v and %v", tc.a, tc.b)
	}
	six := 6.0
	require.Equal(t, &six, commonMultiple(nil, &six))
	require.Equal(t, &six, commonMultiple(&six, nil))
	require.Nil(t, commonMultiple(nil, nil))
}

// The sample entry must not bring back a read-only property that has its name, and
// it must respect maxProperties and propertyNames.
func TestOpenAPIAdditionalPropertiesWithoutRoom(t *testing.T) {
	for name, rest := range map[string]string{
		"read-only property": `"properties":{"additionalPropertyName":{"type":"integer","readOnly":true}}`,
		"maxProperties":      `"maxProperties":0`,
		"propertyNames":      `"propertyNames":{"enum":["en","fr"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","additionalProperties":{"type":"string"},`+rest+`}`)
			require.Empty(t, body)
		})
	}
}

// OpenAPI 3.1 const is the only allowed value and does not need a type, so it
// must not be taken for a schema that accepts any value.
func TestOpenAPIUntypedConst(t *testing.T) {
	body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"kind":{"const":"cat"}}}`)
	require.Equal(t, map[string]interface{}{"kind": "cat"}, body)
}

// An untyped schema with "not" does not accept every value, and the OpenAPI 3.1
// schema false accepts none, so there is no request.
func TestOpenAPIUntypedNotAndFalseAreSkipped(t *testing.T) {
	for _, property := range []string{`{"not":{"type":"string"}}`, `{"allOf":[{"not":{"type":"string"}}]}`, `false`} {
		t.Run(property, func(t *testing.T) {
			spec := specWithSchemas(`"Top":{"type":"object","properties":{"value":` + property + `}}`)
			require.Empty(t, parseRecursive(t, strings.Replace(spec, "3.0.0", "3.1.0", 1)))
		})
	}
}

// Validating a value against an untyped recursive schema does not end, so two
// allOf members that share such a field used to overflow the stack.
func TestOpenAPIAllOfSharedUntypedRecursiveField(t *testing.T) {
	for name, rule := range map[string]string{
		"properties":   `{"properties":{"value":{},"and":{"$ref":"#/components/schemas/Rule"}}}`,
		"alternatives": `{"anyOf":[{"allOf":[{"$ref":"#/components/schemas/Rule"}]},{"properties":{"value":{}}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := bodyOfTop(t, "3.0.0", `"Rule":`+rule+`,
"A":{"type":"object","properties":{"rule":{"$ref":"#/components/schemas/Rule"}}},
"Top":{"allOf":[{"$ref":"#/components/schemas/A"},{"$ref":"#/components/schemas/A"}]}`)
			require.Equal(t, map[string]interface{}{"rule": map[string]interface{}{"value": "string"}}, body)
		})
	}
}

// A recursive schema with a type is validated, so its enum value is kept.
func TestOpenAPIAllOfSharedTypedRecursiveField(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Plain":{"type":"object","properties":{"kind":{"type":"string"}}},
"Node":{"type":"object","properties":{"kind":{"type":"string","enum":["leaf"]},"next":{"$ref":"#/components/schemas/Node"}}},
"Top":{"allOf":[{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Plain"}}},{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Node"}}}]}`)
	require.Equal(t, map[string]interface{}{"node": map[string]interface{}{"kind": "leaf"}}, body)
}

// An untyped cycle further down does not keep the other fields from being checked.
func TestOpenAPIAllOfSharedFieldNextToUntypedCycle(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Rule":{"readOnly":true,"properties":{"and":{"$ref":"#/components/schemas/Rule"}}},
"Plain":{"type":"object","properties":{"kind":{"type":"string"}}},
"Node":{"type":"object","properties":{"kind":{"type":"string","enum":["leaf"]},"rule":{"$ref":"#/components/schemas/Rule"}}},
"Top":{"allOf":[{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Plain"}}},{"type":"object","properties":{"node":{"$ref":"#/components/schemas/Node"}}}]}`)
	require.Equal(t, map[string]interface{}{"node": map[string]interface{}{"kind": "leaf"}}, body)
}

// An untyped map of itself must end like a typed one.
func TestOpenAPIUntypedRecursiveMap(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Tree":{"additionalProperties":{"$ref":"#/components/schemas/Tree"}},
"Top":{"type":"object","properties":{"name":{"type":"string"},"tree":{"$ref":"#/components/schemas/Tree"}}}`)
	require.Equal(t, map[string]interface{}{"name": "string", "tree": map[string]interface{}{}}, body)
}

// Every level leads to the one below it twice, so a check that follows all
// references takes minutes for these short documents. A oneOf chain is only slow
// if the alternative that fits is visited again.
func TestOpenAPISharedReferencesAreFast(t *testing.T) {
	for name, level := range map[string]string{
		"allOf": `{"allOf":[{"$ref":"#/components/schemas/N%[1]d"},{"$ref":"#/components/schemas/N%[1]d"}]}`,
		"oneOf": `{"oneOf":[{"$ref":"#/components/schemas/N%[1]d"},{"type":"integer"}]}`,
		"anyOf": `{"anyOf":[{"$ref":"#/components/schemas/N%[1]d"},{"type":"integer"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			schemas := `"N0":{"type":"string"},`
			for i := 1; i <= 40; i++ {
				schemas += fmt.Sprintf(`"N%d":`, i) + fmt.Sprintf(level, i-1) + ","
			}
			done := make(chan map[string]interface{}, 1)
			go func() {
				done <- bodyOfTop(t, "3.0.0", schemas+`"Top":{"type":"object","properties":{"value":{"enum":["x"],"allOf":[{"$ref":"#/components/schemas/N40"}]}}}`)
			}()
			select {
			case body := <-done:
				require.Equal(t, map[string]interface{}{"value": "x"}, body)
			case <-time.After(20 * time.Second):
				t.Fatal("the check does not end in time")
			}
		})
	}
}

// Alternatives that cannot be satisfied must not be tried again and again, or the
// work grows with the third power of the depth.
func TestOpenAPIDeepAllOfStopsAtFirstConflict(t *testing.T) {
	property := openapi3.NewSchemaRef("", openapi3.NewStringSchema())
	schema := &openapi3.Schema{MinProps: 2, Properties: openapi3.Schemas{"a": property, "b": property}}
	for i := 0; i < 60; i++ {
		alternatives := &openapi3.Schema{OneOf: openapi3.SchemaRefs{{Value: &openapi3.Schema{Required: []string{"a"}}}, {Value: &openapi3.Schema{Required: []string{"b"}}}}}
		schema = &openapi3.Schema{AllOf: openapi3.SchemaRefs{{Value: schema}, {Value: alternatives}}}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	example, err := generateExampleFromSchema(schema)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Equal(t, map[string]interface{}{"a": "string", "b": "string"}, example)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(100<<20), "allocated bytes")
}
