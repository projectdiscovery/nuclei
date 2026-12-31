package openapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/pkg/errors"
)

// From: https://github.com/danielgtaylor/apisprout/blob/master/example.go

func getSchemaExample(schema *openapi3.Schema) (interface{}, bool) {
	if schema.Example != nil {
		return schema.Example, true
	}

	if schema.Default != nil {
		return schema.Default, true
	}

	if schema.Const != nil {
		return schema.Const, true
	}

	if len(schema.Enum) > 0 {
		return schema.Enum[0], true
	}
	return nil, false
}

// stringFormatExample returns an example string based on the given format.
// http://json-schema.org/latest/json-schema-validation.html#rfc.section.7.3
func stringFormatExample(format string) string {
	switch format {
	case "date":
		// https://tools.ietf.org/html/rfc3339
		return "2018-07-23"
	case "date-time":
		// This is the date/time of API Sprout's first commit! :-)
		return "2018-07-23T22:58:00-07:00"
	case "time":
		return "22:58:00-07:00"
	case "email":
		return "email@example.com"
	case "hostname":
		// https://tools.ietf.org/html/rfc2606#page-2
		return "example.com"
	case "ipv4":
		// https://tools.ietf.org/html/rfc5737
		return "198.51.100.0"
	case "ipv6":
		// https://tools.ietf.org/html/rfc3849
		return "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
	case "uri":
		return "https://tools.ietf.org/html/rfc3986"
	case "uri-template":
		// https://tools.ietf.org/html/rfc6570
		return "http://example.com/dictionary/{term:1}/{term}"
	case "json-pointer":
		// https://tools.ietf.org/html/rfc6901
		return "#/components/parameters/term"
	case "regex":
		// https://stackoverflow.com/q/3296050/164268
		return "/^1?$|^(11+?)\\1+$/"
	case "uuid":
		// https://www.ietf.org/rfc/rfc4122.txt
		return "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
	case "password":
		return "********"
	case "binary":
		return "sagefuzzertest"
	}
	return ""
}

// excludeFromMode will exclude a schema if the mode is request and the schema
// is read-only
func excludeFromMode(schema *openapi3.Schema) bool {
	if schema == nil {
		return true
	}

	if schema.ReadOnly {
		return true
	}
	return false
}

// numberExample picks a number inside the bounds of the schema: zero when it
// fits, else the nearest bound, or a value between two exclusive bounds. It
// honours OpenAPI 3.0 boolean and 3.1 numeric exclusive bounds, whole numbers
// for integers and multipleOf, which may be fractional.
func numberExample(schema *openapi3.Schema, integer bool) float64 {
	lo, hi := math.Inf(-1), math.Inf(1)
	loExclusive, hiExclusive := false, false
	if schema.Min != nil {
		lo, loExclusive = *schema.Min, schema.ExclusiveMin.IsTrue()
	}
	if v := schema.ExclusiveMin.Value; v != nil && *v >= lo {
		lo, loExclusive = *v, true
	}
	if schema.Max != nil {
		hi, hiExclusive = *schema.Max, schema.ExclusiveMax.IsTrue()
	}
	if v := schema.ExclusiveMax.Value; v != nil && *v <= hi {
		hi, hiExclusive = *v, true
	}
	valid := func(x float64) bool {
		return (x > lo || (!loExclusive && x == lo)) && (x < hi || (!hiExclusive && x == hi))
	}

	value := 0.0
	if !valid(value) {
		below := value < lo || (value == lo && loExclusive)
		switch {
		case below && !loExclusive:
			value = lo
		case below && !math.IsInf(hi, 1):
			// both bounds exclusive: half way
			value = (lo + hi) / 2.0
		case below:
			value = lo + 1
		case !hiExclusive:
			value = hi
		case !math.IsInf(lo, -1):
			value = (lo + hi) / 2.0
		default:
			value = hi - 1
		}
	}
	if integer && value != math.Trunc(value) {
		for _, candidate := range []float64{math.Ceil(value), math.Floor(value)} {
			if valid(candidate) {
				value = candidate
				break
			}
		}
	}
	if schema.MultipleOf != nil && *schema.MultipleOf > 0 {
		step := *schema.MultipleOf
		base := math.Ceil(value / step)
		for i := 0.0; i <= 1000; i++ {
			for _, k := range []float64{base + i, base - 1 - i} {
				candidate := k * step
				if valid(candidate) && (!integer || candidate == math.Trunc(candidate)) {
					return candidate
				}
			}
		}
	}
	return value
}

// hasType reports whether the schema declares typ. OpenAPI 3.1 allows a list
// such as ["string", "null"], which a single-type check does not match.
func hasType(schema *openapi3.Schema, typ string) bool {
	return schema.Type != nil && slices.Contains(schema.Type.Slice(), typ)
}

// isRequired checks whether a key is actually required.
func isRequired(schema *openapi3.Schema, key string) bool {
	return slices.Contains(schema.Required, key)
}

type cachedSchema struct {
	pending bool
	out     interface{}
	err     error
}

var (
	// ErrRecursive is when a schema is impossible to represent because it infinitely recurses.
	ErrRecursive = errors.New("Recursive schema")

	// ErrNoExample is sent when no example was found for an operation.
	ErrNoExample = errors.New("No example found")

	errAllOfTypes = errors.New("allOf combines an object with another type")
)

func openAPIExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (out interface{}, err error) {
	if ex, ok := getSchemaExample(schema); ok {
		return ex, nil
	}

	cached, ok := cache[schema]
	if !ok {
		cached = &cachedSchema{
			pending: true,
		}
		cache[schema] = cached
	} else if cached.pending {
		return nil, ErrRecursive
	} else {
		// a schema that failed fails the same way each time it is looked up
		return cached.out, cached.err
	}

	defer func() {
		cached.pending = false
		cached.out = out
		cached.err = err
		if err == ErrRecursive {
			// the recursion belongs to the schemas being built right now, so a
			// later lookup, once they are done, must try again
			delete(cache, schema)
		}
	}()

	// Handle combining keywords
	if len(schema.OneOf) > 0 {
		ex, selected, err := firstCandidateExample(schema, schema.OneOf, cache)
		if err != nil {
			return ex, err
		}
		return withOwnProperties(schema, ex, selected, cache)
	}
	if len(schema.AnyOf) > 0 {
		ex, selected, err := firstCandidateExample(schema, schema.AnyOf, cache)
		if err != nil {
			return ex, err
		}
		return withOwnProperties(schema, ex, selected, cache)
	}
	if len(schema.AllOf) > 0 {
		example, found, err := allOfExample(schema, cache)
		if err != nil {
			return nil, err
		}
		if found {
			return withOwnProperties(schema, example, nil, cache)
		}
		// The members only constrain the value, so the type is the schema's own.
	}

	switch {
	case hasType(schema, "boolean"):
		return true, nil
	case hasType(schema, "number"), hasType(schema, "integer"):
		integerOnly := hasType(schema, "integer") && !hasType(schema, "number")
		value := numberExample(schema, integerOnly)

		if integerOnly {
			return int(value), nil
		}
		return value, nil
	case hasType(schema, "string"):
		if ex := stringFormatExample(schema.Format); ex != "" {
			return ex, nil
		}
		example := "string"

		for schema.MinLength > uint64(len(example)) {
			example += example
		}

		if schema.MaxLength != nil && *schema.MaxLength < uint64(len(example)) {
			example = example[:*schema.MaxLength]
		}
		return example, nil
	case hasType(schema, "array"), schema.Items != nil:
		example := []interface{}{}

		if schema.Items != nil && schema.Items.Value != nil {
			ex, err := nestedExample(schema.Items.Value, cache)
			if err == ErrRecursive {
				// Keep the sentinel so the parent object skips an optional
				// property such as a tree's children instead of failing whole.
				return nil, err
			} else if err != nil {
				return nil, fmt.Errorf("can't get example for array item: %+v", err)
			}

			example = append(example, ex)

			for uint64(len(example)) < schema.MinItems {
				example = append(example, ex)
			}
		}
		return example, nil
	case hasType(schema, "object"), len(schema.Properties) > 0:
		return objectExample(schema, cache)
	}
	return nil, ErrNoExample
}

// allOfExample merges the examples of the allOf members. A member without an
// example, such as {required: [id]}, only constrains the others and is skipped.
// Members that are not objects, such as a reference to an enum, each have a value
// of their own, and the first one that fits every member is used. It reports
// false when no member has an example.
func allOfExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, bool, error) {
	var object map[string]interface{}
	var values []interface{}
	var members []*openapi3.Schema

	for _, member := range schema.AllOf {
		members = append(members, member.Value)

		candidate, err := openAPIExample(member.Value, cache)
		if err == ErrNoExample {
			continue
		} else if err != nil {
			return nil, false, err
		}

		fields, ok := candidate.(map[string]interface{})
		if !ok {
			values = append(values, candidate)
			continue
		}

		if object == nil {
			object = map[string]interface{}{}
		}
		for k, v := range fields {
			if current, exists := object[k]; exists {
				v = compatibleValue(k, current, v, schema, nil)
			}
			object[k] = v
		}
	}

	if len(values) == 0 {
		return object, object != nil, nil
	}
	if object != nil {
		return nil, false, errAllOfTypes
	}
	for _, value := range values {
		if fitsSchemas(value, members) {
			return value, true, nil
		}
	}
	return values[0], true, nil
}

// nestedExample returns the example of a property, a list item or an additional
// property. A schema that declares no type accepts any value, except for what
// "not" excludes, so a string stands in for it instead of failing the whole body.
func nestedExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	example, err := openAPIExample(schema, cache)
	if err == ErrNoExample && schema.Type == nil && schema.Not == nil {
		return "string", nil
	}
	return example, err
}

// objectExample builds the example of the properties declared on the schema.
func objectExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	example := map[string]interface{}{}

	for k, v := range schema.Properties {
		if excludeFromMode(v.Value) {
			continue
		}

		ex, err := nestedExample(v.Value, cache)
		if err == ErrRecursive {
			if isRequired(schema, k) {
				return nil, err
			}
		} else if err != nil {
			return nil, fmt.Errorf("can't get example for '%s': %+v", k, err)
		} else {
			example[k] = ex
		}
	}

	if len(example) == 0 && schema.AdditionalProperties.Schema != nil {
		addl := schema.AdditionalProperties.Schema.Value

		if !excludeFromMode(addl) {
			// A map without declared properties gets one entry, so that it is
			// not empty. The entry is optional, so it is left out when its
			// schema is recursive or has no example.
			if ex, err := nestedExample(addl, cache); err == nil {
				example["additionalPropertyName"] = ex
			}
		}
	}
	return example, nil
}

// firstCandidateExample returns the example of the first oneOf or anyOf
// candidate that has one. When the schema also declares properties of its own,
// the first candidate that is an object is preferred, so they have an object to
// join; otherwise the first candidate with an example is used.
func firstCandidateExample(schema *openapi3.Schema, candidates openapi3.SchemaRefs, cache map[*openapi3.Schema]*cachedSchema) (interface{}, *openapi3.Schema, error) {
	var first interface{}
	var firstSchema *openapi3.Schema
	var firstFound bool
	var lastErr error
	for _, candidate := range candidates {
		ex, err := openAPIExample(candidate.Value, cache)
		if err != nil {
			lastErr = err
			continue
		}
		if len(schema.Properties) == 0 || isObjectExample(ex) {
			return ex, candidate.Value, nil
		}
		if !firstFound {
			first, firstSchema, firstFound = ex, candidate.Value, true
		}
	}
	if firstFound {
		return first, firstSchema, nil
	}
	return nil, nil, lastErr
}

// compatibleValue picks, of two examples for the same field, the one that fits
// every schema declaring that field in the combined schema, so an enum value is
// not replaced by a free string. The allOf members all apply; of the oneOf and
// anyOf alternatives only the selected one does. The first value wins when both
// or neither fit.
func compatibleValue(key string, first, second interface{}, combined, selected *openapi3.Schema) interface{} {
	var declared []*openapi3.Schema
	add := func(s *openapi3.Schema) {
		if s == nil {
			return
		}
		if prop := s.Properties[key]; prop != nil && prop.Value != nil {
			declared = append(declared, prop.Value)
		}
	}
	add(combined)
	for _, member := range combined.AllOf {
		if member != nil {
			add(member.Value)
		}
	}
	add(selected)
	if fitsSchemas(first, declared) || !fitsSchemas(second, declared) {
		return first
	}
	return second
}

// fitsSchemas reports whether an example is valid for every schema. A schema that
// leads into an untyped cycle is not checked, because VisitJSON never returns for
// it.
func fitsSchemas(example interface{}, schemas []*openapi3.Schema) bool {
	generic := toGenericJSON(example)
	for _, schema := range schemas {
		if hasUntypedCycle(schema, make(map[*openapi3.Schema]bool)) {
			continue
		}
		if schema.VisitJSON(generic) != nil {
			return false
		}
	}
	return true
}

// hasUntypedCycle reports whether the schema leads to one that refers back to
// itself without declaring a type, such as Rule: {properties: {and: Rule}}. The
// map holds the schemas seen so far, with true for the untyped ones that are
// still being walked.
func hasUntypedCycle(schema *openapi3.Schema, seen map[*openapi3.Schema]bool) bool {
	if walking, ok := seen[schema]; ok {
		return walking
	}
	seen[schema] = schema.Type == nil
	defer func() { seen[schema] = false }()

	refs := slices.Concat(
		schema.AllOf, schema.OneOf, schema.AnyOf, schema.PrefixItems,
		openapi3.SchemaRefs{
			schema.Not, schema.Items, schema.Contains, schema.PropertyNames,
			schema.If, schema.Then, schema.Else, schema.ContentSchema,
			schema.AdditionalProperties.Schema, schema.UnevaluatedItems.Schema, schema.UnevaluatedProperties.Schema,
		},
	)
	for _, schemas := range []openapi3.Schemas{schema.Properties, schema.PatternProperties, schema.DependentSchemas} {
		refs = slices.AppendSeq(refs, maps.Values(schemas))
	}
	return slices.ContainsFunc(refs, func(ref *openapi3.SchemaRef) bool {
		return ref != nil && ref.Value != nil && hasUntypedCycle(ref.Value, seen)
	})
}

// toGenericJSON converts an example to the types a decoded JSON document has.
func toGenericJSON(value interface{}) interface{} {
	data, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var generic interface{}
	if err := json.Unmarshal(data, &generic); err != nil {
		return value
	}
	return generic
}

// isObjectExample reports whether an example is a JSON object.
func isObjectExample(example interface{}) bool {
	_, ok := example.(map[string]interface{})
	return ok
}

// withOwnProperties adds the properties declared next to allOf, oneOf or anyOf
// to the example of the combined schemas, which would otherwise drop them.
func withOwnProperties(schema *openapi3.Schema, combined interface{}, selected *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	if len(schema.Properties) == 0 {
		return combined, nil
	}
	merged, ok := combined.(map[string]interface{})
	if !ok {
		return combined, nil
	}
	own, err := objectExample(schema, cache)
	if err != nil {
		return nil, err
	}
	// copy: the combined example may be a cached example of another schema
	result := maps.Clone(merged)
	if ownMap, ok := own.(map[string]interface{}); ok {
		for k, v := range ownMap {
			if current, exists := result[k]; exists {
				v = compatibleValue(k, current, v, schema, selected)
			}
			result[k] = v
		}
	}
	return result, nil
}

// generateExampleFromSchema creates an example structure from an OpenAPI 3 schema
// object, which is an extended subset of JSON Schema.
//
// https://github.com/OAI/OpenAPI-Specification/blob/master/versions/3.0.1.md#schemaObject
func generateExampleFromSchema(schema *openapi3.Schema) (interface{}, error) {
	return openAPIExample(schema, make(map[*openapi3.Schema]*cachedSchema)) // TODO: Use caching
}

func generateEmptySchemaValue(contentType string) *openapi3.Schema {
	schema := &openapi3.Schema{}
	objectType := &openapi3.Types{"object"}
	stringType := &openapi3.Types{"string"}

	switch contentType {
	case "application/json":
		schema.Type = objectType
		schema.Properties = make(map[string]*openapi3.SchemaRef)
	case "application/xml":
		schema.Type = stringType
		schema.Format = "xml"
		schema.Example = "<?xml version=\"1.0\"?><root/>"
	case "text/plain":
		schema.Type = stringType
	case "application/x-www-form-urlencoded":
		schema.Type = objectType
		schema.Properties = make(map[string]*openapi3.SchemaRef)
	case "multipart/form-data":
		schema.Type = objectType
		schema.Properties = make(map[string]*openapi3.SchemaRef)
	case "application/octet-stream":
	default:
		schema.Type = stringType
		schema.Format = "binary"
	}

	return schema
}
