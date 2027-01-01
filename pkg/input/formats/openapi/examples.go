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

	// "const": null is not seen here, because the loader gives nil for it as well
	// as for a schema without const. A schema with "enum": [null] gives null.
	if schema.Const != nil {
		return schema.Const, true
	}

	if len(schema.Enum) > 0 {
		if len(schema.AllOf) > 0 {
			for _, value := range schema.Enum {
				if fitsSchemas(value, []*openapi3.Schema{schema}) {
					return value, true
				}
			}
		}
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

	errNoCommonValue = errors.New("no value fits all schemas of the allOf")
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

	// Handle combining keywords. Alternatives without an example, such as
	// {required: [id]}, only constrain the value, so it is built from the rest.
	if len(schema.OneOf) > 0 {
		ex, selected, err := firstCandidateExample(schema, schema.OneOf, cache)
		if err == nil {
			return withOwnProperties(schema, ex, selected, cache)
		} else if err != ErrNoExample {
			return ex, err
		}
		rest := *schema
		rest.OneOf = nil
		if ex, err = openAPIExample(&rest, cache); err != nil {
			return nil, err
		}
		ex, _ = fitOneAlternative(schema, ex)
		return ex, nil
	}
	if len(schema.AnyOf) > 0 {
		ex, selected, err := firstCandidateExample(schema, schema.AnyOf, cache)
		if err == nil {
			return withOwnProperties(schema, ex, selected, cache)
		} else if err != ErrNoExample {
			return ex, err
		}
	}
	if len(schema.AllOf) > 0 {
		return allOfExample(schema, cache)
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
		return stringExample(schema), nil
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
	case hasType(schema, "object"), len(schema.Properties) > 0, schema.Type == nil && isMap(schema):
		return objectExample(schema, cache)
	}
	return nil, ErrNoExample
}

// isMap reports whether a schema says something about additional properties.
func isMap(schema *openapi3.Schema) bool {
	return schema.AdditionalProperties.Has != nil || schema.AdditionalProperties.Schema != nil
}

// shortFormatExamples are used when the usual example of a format is too long.
var shortFormatExamples = map[string]string{
	"email":     "a@b.co",
	"date-time": "2018-07-23T22:58:00Z",
	"uuid":      "f81d4fae7dec11d0a76500a0c91e6bf6",
}

// stringExample returns a string whose length fits the schema, and that has its
// format if there is an example of that length.
func stringExample(schema *openapi3.Schema) string {
	for _, ex := range []string{stringFormatExample(schema.Format), shortFormatExamples[schema.Format]} {
		length := uint64(len(ex))
		if ex != "" && length >= schema.MinLength && (schema.MaxLength == nil || length <= *schema.MaxLength) {
			return ex
		}
	}
	example := "string"

	for schema.MinLength > uint64(len(example)) {
		example += example
	}

	if schema.MaxLength != nil && *schema.MaxLength < uint64(len(example)) {
		example = example[:*schema.MaxLength]
	}
	return example
}

// allOfExample merges the examples of the allOf members when they are objects.
// Members that are not objects, such as a reference to an enum, share one value,
// which is chosen by allOfValue. A member without an example, such as
// {required: [id]}, only constrains the others.
func allOfExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	var object map[string]interface{}
	var values []interface{}
	var constraints []*openapi3.Schema

	for _, member := range schema.AllOf {
		candidate, err := openAPIExample(member.Value, cache)
		if err == ErrNoExample {
			// such as {required: [a]} or {not: {type: object}}
			constraints = append(constraints, allOfParts(member.Value, make(map[*openapi3.Schema]bool))...)
			continue
		} else if err != nil {
			return nil, err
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

	if object == nil {
		return allOfValue(schema, values, cache)
	}
	example, err := withOwnProperties(schema, object, nil, cache)
	if err != nil {
		return nil, err
	}
	example = fitAlternatives(allOfParts(schema, make(map[*openapi3.Schema]bool)), example)
	if len(values) == 0 {
		for _, constraint := range constraints {
			// {not: {required: [a, b]}} accepts some objects, {not: {type: object}} none
			only := &openapi3.Schema{Not: constraint.Not, Always: constraint.Always}
			if !couldFit(example, only) && !couldFit(map[string]interface{}{}, only) {
				return nil, errNoCommonValue
			}
		}
		return example, nil
	}
	// a member such as {anyOf: [string, object]} has given one of its alternatives,
	// and may accept what another member has given
	for _, candidate := range append([]interface{}{example}, values...) {
		if couldFit(candidate, schema) {
			return candidate, nil
		}
	}
	return nil, errNoCommonValue
}

// fitAlternatives calls fitOneAlternative for the schemas of an allOf. If one of
// them cannot be satisfied, no change of the others makes the object valid.
func fitAlternatives(parts []*openapi3.Schema, example interface{}) interface{} {
	fits := true
	for i := 0; i < len(parts) && fits; i++ {
		example, fits = fitOneAlternative(parts[i], example, parts...)
	}
	return example
}

// fitOneAlternative returns the object without the properties that make it fit
// more than one of the oneOf alternatives, such as {required: [a]} and
// {required: [b]}. If that is not the reason why it does not fit, or if one of the
// other schemas would no longer accept it, it is returned as it is, with false.
func fitOneAlternative(schema *openapi3.Schema, example interface{}, others ...*openapi3.Schema) (interface{}, bool) {
	object, ok := example.(map[string]interface{})
	if !ok || len(schema.OneOf) == 0 || couldFit(object, schema) {
		return example, true
	}
	required := make(map[string]bool)
	for _, other := range others {
		for _, name := range other.Required {
			required[name] = true
		}
	}
	for i, selected := range schema.OneOf {
		reduced := maps.Clone(object)
		for j, other := range schema.OneOf {
			for _, name := range other.Value.Required {
				if i != j && !required[name] && !isRequired(selected.Value, name) {
					delete(reduced, name)
				}
			}
		}
		if len(reduced) < len(object) && couldFit(reduced, schema) && !slices.ContainsFunc(others, func(other *openapi3.Schema) bool {
			return !couldFit(reduced, other) && couldFit(object, other)
		}) {
			return reduced, true
		}
	}
	return example, false
}

// dropSampleEntry removes the sample entry of a map from an object if the schema
// or one of its allOf members only accepts the object without it, for example
// because of additionalProperties: false. A property that is declared under the
// same name is not a sample and stays.
func dropSampleEntry(schema *openapi3.Schema, object map[string]interface{}) map[string]interface{} {
	if _, ok := object[sampleEntryName]; !ok || declaresProperty(schema, sampleEntryName, make(map[*openapi3.Schema]bool)) {
		return object
	}
	reduced := maps.Clone(object)
	delete(reduced, sampleEntryName)
	for _, part := range allOfParts(schema, make(map[*openapi3.Schema]bool)) {
		if !couldFit(object, part) && couldFit(reduced, part) {
			return reduced
		}
	}
	return object
}

// declaresProperty reports whether the schema, or one that it is combined with,
// declares a property that examples include, or requires it.
func declaresProperty(schema *openapi3.Schema, name string, seen map[*openapi3.Schema]bool) bool {
	if schema == nil || seen[schema] {
		return false
	}
	seen[schema] = true
	if property := schema.Properties[name]; property != nil {
		if !excludeFromMode(property.Value) {
			return true
		}
	} else if isRequired(schema, name) {
		return true
	}
	return slices.ContainsFunc(slices.Concat(schema.AllOf, schema.OneOf, schema.AnyOf), func(ref *openapi3.SchemaRef) bool {
		return ref != nil && declaresProperty(ref.Value, name, seen)
	})
}

// allOfValue returns a value for a schema whose allOf members are not objects.
// It uses the first one that fits the whole schema of the values that the members
// declare, such as an example or an enum, a value built from all constraints
// together, and the examples of the members. If none fits because of a constraint
// that examples do not honour in general, such as uniqueItems, the first of them
// is still used.
func allOfValue(schema *openapi3.Schema, examples []interface{}, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	parts := allOfParts(schema, make(map[*openapi3.Schema]bool))
	merged, err := mergeConstraints(parts)
	if err != nil {
		return nil, err
	}
	if err := dropImpossibleTypes(merged); err != nil {
		return nil, err
	}
	value, valueErr := openAPIExample(merged, cache)
	if merged.Type.Is("null") {
		value, valueErr = nil, nil
	}
	if len(examples) == 0 {
		if valueErr != nil {
			return nil, valueErr
		}
		return fitAlternatives(parts, value), nil
	}

	var candidates []interface{}
	for i, part := range parts {
		if declared, ok := getSchemaExample(part); ok {
			candidates = append(candidates, declared)
		}

		allowed := part.Enum
		if part.Const != nil {
			allowed = []interface{}{part.Const}
		}
		candidates = append(candidates, allowed...)

		// Values that break their own schema, such as the numbers in
		// {type: string, enum: [1, 2]}, are a mistake there and no conflict.
		allowed = slices.DeleteFunc(slices.Clone(allowed), func(value interface{}) bool {
			return !couldFit(value, part)
		})
		others := slices.Delete(slices.Clone(parts), i, i+1)
		if len(allowed) > 0 && !slices.ContainsFunc(allowed, func(value interface{}) bool {
			return couldFit(value, others...)
		}) {
			return nil, errNoCommonValue
		}
	}
	if valueErr == nil {
		candidates = append(candidates, value)
	}
	candidates = append(candidates, examples...)

	// examples are not built from a pattern, so it is only a preference
	for _, opts := range [][]openapi3.SchemaValidationOption{nil, {openapi3.DisablePatternValidation()}} {
		for _, candidate := range candidates {
			if fitsSchemas(candidate, []*openapi3.Schema{schema}, opts...) {
				return candidate, nil
			}
		}
	}
	return candidates[0], nil
}

// dropImpossibleTypes removes the types that have no value within the bounds of
// the schema. It fails when no type is left.
func dropImpossibleTypes(schema *openapi3.Schema) error {
	noArray := schema.MaxItems != nil && schema.MinItems > *schema.MaxItems
	if schema.Type == nil {
		if noArray {
			schema.Items = nil
		}
		return nil
	}

	bounds := []*openapi3.Schema{{
		Min: schema.Min, ExclusiveMin: schema.ExclusiveMin,
		Max: schema.Max, ExclusiveMax: schema.ExclusiveMax,
	}}
	types := slices.DeleteFunc(slices.Clone(schema.Type.Slice()), func(typ string) bool {
		switch typ {
		case "string":
			return schema.MaxLength != nil && schema.MinLength > *schema.MaxLength
		case "array":
			return noArray
		case "integer":
			value := numberExample(schema, true)
			return value != math.Trunc(value) || !fitsSchemas(value, bounds)
		case "number":
			return !fitsSchemas(numberExample(schema, false), bounds)
		}
		return false
	})
	if len(types) == 0 {
		return errNoCommonValue
	}
	if !slices.Contains(types, "array") {
		// items alone would still give an array
		schema.Items = nil
	}
	schema.Type = (*openapi3.Types)(&types)
	return nil
}

// allOfParts returns the schema and its allOf members, at any depth, as copies
// without their allOf.
func allOfParts(schema *openapi3.Schema, seen map[*openapi3.Schema]bool) []*openapi3.Schema {
	if schema == nil || seen[schema] {
		return nil
	}
	seen[schema] = true

	part := *schema
	part.AllOf = nil
	parts := []*openapi3.Schema{&part}
	for _, member := range schema.AllOf {
		parts = append(parts, allOfParts(member.Value, seen)...)
	}
	return parts
}

// mergeConstraints returns a copy of the first schema that also has the type,
// the format, the bounds and the items of the others. It fails when no value has
// all the types.
func mergeConstraints(schemas []*openapi3.Schema) (*openapi3.Schema, error) {
	merged := *schemas[0]
	merged.Type = nil
	for _, schema := range schemas {
		if schema.Always != nil && !*schema.Always {
			return nil, errNoCommonValue
		}
		if types := schema.Type.Slice(); types != nil {
			if schema.Nullable {
				types = append(slices.Clone(types), "null")
			}
			if merged.Type != nil {
				types = commonTypes(merged.Type.Slice(), types)
			}
			if len(types) == 0 {
				return nil, errNoCommonValue
			}
			merged.Type = (*openapi3.Types)(&types)
		}
		if merged.Format == "" {
			merged.Format = schema.Format
		}
		if merged.Items == nil {
			merged.Items = schema.Items
		}
		merged.MultipleOf = commonMultiple(merged.MultipleOf, schema.MultipleOf)
		merged.MinLength = max(merged.MinLength, schema.MinLength)
		merged.MinItems = max(merged.MinItems, schema.MinItems)
		if merged.MaxLength == nil || schema.MaxLength != nil && *schema.MaxLength < *merged.MaxLength {
			merged.MaxLength = schema.MaxLength
		}
		if merged.MaxItems == nil || schema.MaxItems != nil && *schema.MaxItems < *merged.MaxItems {
			merged.MaxItems = schema.MaxItems
		}
		// numberExample reads an exclusive bound from both fields, so the two
		// notations can be kept side by side
		if schema.Min != nil && (merged.Min == nil || *schema.Min > *merged.Min ||
			*schema.Min == *merged.Min && schema.ExclusiveMin.IsTrue()) {
			merged.Min, merged.ExclusiveMin.Bool = schema.Min, schema.ExclusiveMin.Bool
		}
		if schema.Max != nil && (merged.Max == nil || *schema.Max < *merged.Max ||
			*schema.Max == *merged.Max && schema.ExclusiveMax.IsTrue()) {
			merged.Max, merged.ExclusiveMax.Bool = schema.Max, schema.ExclusiveMax.Bool
		}
		if v := schema.ExclusiveMin.Value; v != nil && (merged.ExclusiveMin.Value == nil || *v > *merged.ExclusiveMin.Value) {
			merged.ExclusiveMin.Value = v
		}
		if v := schema.ExclusiveMax.Value; v != nil && (merged.ExclusiveMax.Value == nil || *v < *merged.ExclusiveMax.Value) {
			merged.ExclusiveMax.Value = v
		}
	}
	return &merged, nil
}

// commonMultiple returns the multipleOf of a value that has to respect both. That
// is the least common multiple of whole numbers. The first one is kept if one of
// them is a fraction, or if a float64 cannot hold the result exactly.
func commonMultiple(a, b *float64) *float64 {
	if a == nil {
		return b
	}
	const maxExact = 1 << 53
	whole := func(x *float64) bool {
		return x != nil && *x >= 1 && *x <= maxExact && *x == math.Trunc(*x)
	}
	if !whole(a) || !whole(b) {
		return a
	}
	divisor, rest := int64(*a), int64(*b)
	for rest != 0 {
		divisor, rest = rest, divisor%rest
	}
	factor := int64(*b) / divisor
	if factor > maxExact/int64(*a) {
		return a
	}
	multiple := float64(int64(*a) * factor)
	return &multiple
}

// commonTypes returns the types that both lists allow. Every integer is a number.
func commonTypes(a, b []string) []string {
	var common []string
	for _, typ := range []string{"string", "number", "integer", "boolean", "array", "object", "null"} {
		allows := func(types []string) bool {
			return slices.Contains(types, typ) || typ == "integer" && slices.Contains(types, "number")
		}
		if allows(a) && allows(b) {
			common = append(common, typ)
		}
	}
	return common
}

// nestedExample returns the example of a property, a list item or an additional
// property. A schema that declares no type accepts any value that respects its
// constraints, so it gets a string that fits its length instead of failing the
// whole body. A schema with "not" still fails.
func nestedExample(schema *openapi3.Schema, cache map[*openapi3.Schema]*cachedSchema) (interface{}, error) {
	example, err := openAPIExample(schema, cache)
	if err != ErrNoExample {
		return example, err
	}
	parts := allOfParts(schema, make(map[*openapi3.Schema]bool))
	merged, mergeErr := mergeConstraints(parts)
	if mergeErr != nil || merged.Type != nil || slices.ContainsFunc(parts, func(part *openapi3.Schema) bool { return part.Not != nil }) {
		return nil, err
	}
	return stringExample(merged), nil
}

// sampleEntryName is the name of the entry that a map gets in its example.
const sampleEntryName = "additionalPropertyName"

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

	if len(schema.Properties) == 0 && schema.AdditionalProperties.Schema != nil && schema.PropertyNames == nil && (schema.MaxProps == nil || *schema.MaxProps > 0) {
		addl := schema.AdditionalProperties.Schema.Value

		if !excludeFromMode(addl) {
			// A map without declared properties gets one entry, so that it is
			// not empty. The entry is optional, so it is left out when its
			// schema is recursive or has no example.
			if ex, err := nestedExample(addl, cache); err == nil {
				example[sampleEntryName] = ex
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

// couldFit reports whether an example is valid for every schema, apart from
// patterns, because examples are not built from them.
func couldFit(example interface{}, schemas ...*openapi3.Schema) bool {
	// without its pattern a schema accepts more, but around a "not" or "oneOf"
	// it can accept less, so the full check counts as well
	return fitsSchemas(example, schemas) || fitsSchemas(example, schemas, openapi3.DisablePatternValidation())
}

// fitsSchemas reports whether an example is valid for every schema.
func fitsSchemas(example interface{}, schemas []*openapi3.Schema, opts ...openapi3.SchemaValidationOption) bool {
	generic := toGenericJSON(example)
	opts = append(opts, openapi3.FailFast())
	copies := make(map[*openapi3.Schema]*checkableSchema)
	for _, schema := range schemas {
		if checkable(schema, copies).VisitJSON(generic, opts...) != nil {
			return false
		}
	}
	return true
}

// maxCheckCost limits how many schemas VisitJSON visits for one value because of
// allOf, oneOf, anyOf and not. It visits a schema again for every reference to it,
// so a short document could otherwise keep it busy for minutes.
const maxCheckCost = 5000

type checkableSchema struct {
	openapi3.Schema
	cost int
}

// checkable returns a copy of the schema that VisitJSON can check:
//   - It first asks IsEmpty, which never returns for an untyped schema that refers
//     to itself, such as Rule: {properties: {and: Rule}}. AllowEmptyValue has no
//     part in the check of a value, but with it IsEmpty answers without following
//     references.
//   - It rejects null for a schema without a type, although "nullable" only
//     applies to schemas with one.
//   - It misses required properties that are read-only, which examples leave out.
//     Its request mode does not, but adds default values to the example and visits
//     the alternatives of oneOf twice.
//   - Combined schemas that cost too much are left out.
func checkable(schema *openapi3.Schema, copies map[*openapi3.Schema]*checkableSchema) *openapi3.Schema {
	if done, ok := copies[schema]; ok {
		return &done.Schema
	}
	result := &checkableSchema{Schema: *schema, cost: 1}
	copies[schema] = result
	result.AllowEmptyValue = true
	result.Required = slices.DeleteFunc(slices.Clone(schema.Required), func(name string) bool {
		property := schema.Properties[name]
		return property != nil && excludeFromMode(property.Value)
	})

	copyRef := func(ref *openapi3.SchemaRef) *openapi3.SchemaRef {
		if ref == nil || ref.Value == nil {
			return ref
		}
		return &openapi3.SchemaRef{Ref: ref.Ref, Value: checkable(ref.Value, copies)}
	}
	for _, ref := range []**openapi3.SchemaRef{
		&result.Not, &result.Items, &result.Contains, &result.PropertyNames,
		&result.If, &result.Then, &result.Else, &result.ContentSchema,
		&result.AdditionalProperties.Schema, &result.UnevaluatedItems.Schema, &result.UnevaluatedProperties.Schema,
	} {
		*ref = copyRef(*ref)
	}
	for _, refs := range []*openapi3.SchemaRefs{&result.AllOf, &result.OneOf, &result.AnyOf, &result.PrefixItems} {
		*refs = slices.Clone(*refs)
		for i, ref := range *refs {
			(*refs)[i] = copyRef(ref)
		}
	}
	for _, refs := range []*openapi3.Schemas{&result.Properties, &result.PatternProperties, &result.DependentSchemas} {
		*refs = maps.Clone(*refs)
		for name, ref := range *refs {
			(*refs)[name] = copyRef(ref)
		}
	}

	// the alternative of an anyOf that fits is visited twice
	combined := slices.Concat(schema.AllOf, schema.OneOf, schema.AnyOf, schema.AnyOf, openapi3.SchemaRefs{schema.Not})
	cost := 1
	for _, ref := range combined {
		if ref != nil && ref.Value != nil {
			cost += copies[ref.Value].cost
		}
	}
	if cost > maxCheckCost {
		result.AllOf, result.OneOf, result.AnyOf, result.Not = nil, nil, nil, nil
	} else {
		result.cost = cost
	}
	if schema.Type == nil && cost == 1 && len(schema.Enum) == 0 && schema.Const == nil {
		result.Nullable = true
	}
	return &result.Schema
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
	merged, ok := combined.(map[string]interface{})
	if !ok {
		return combined, nil
	}
	if len(schema.Properties) == 0 && (len(merged) > 0 || !isMap(schema)) {
		return dropSampleEntry(schema, merged), nil
	}
	own, err := objectExample(schema, cache)
	if err != nil {
		return nil, err
	}
	if len(schema.Properties) == 0 {
		// the sample entry of a map, which the combined schemas may not allow
		if couldFit(own, schema) {
			return own, nil
		}
		return combined, nil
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
	return dropSampleEntry(schema, result), nil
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
