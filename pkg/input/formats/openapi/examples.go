package openapi

import (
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

// isRequired checks whether a key is actually required.
func isRequired(schema *openapi3.Schema, key string) bool {
	return slices.Contains(schema.Required, key)
}

type cachedSchema struct {
	pending bool
	out     interface{}
}

var (
	// ErrRecursive is when a schema is impossible to represent because it infinitely recurses.
	ErrRecursive = errors.New("Recursive schema")

	// ErrNoExample is sent when no example was found for an operation.
	ErrNoExample = errors.New("No example found")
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
		return cached.out, nil
	}

	defer func() {
		cached.pending = false
		cached.out = out
		if err != nil {
			// Do not memoise a failure: a later reference (e.g. a second
			// anyOf branch) must re-evaluate the schema instead of receiving
			// (nil, nil), which would end the branch search with a nil example.
			// Recursion is re-detected through the pending flag on each visit.
			delete(cache, schema)
		}
	}()

	// Handle combining keywords
	if len(schema.OneOf) > 0 {
		var ex interface{}
		var err error

		for _, candidate := range schema.OneOf {
			ex, err = openAPIExample(candidate.Value, cache)
			if err == nil {
				break
			}
		}
		return ex, err
	}
	if len(schema.AnyOf) > 0 {
		var ex interface{}
		var err error

		for _, candidate := range schema.AnyOf {
			ex, err = openAPIExample(candidate.Value, cache)
			if err == nil {
				break
			}
		}
		return ex, err
	}
	if len(schema.AllOf) > 0 {
		example := map[string]interface{}{}

		for _, allOf := range schema.AllOf {
			candidate, err := openAPIExample(allOf.Value, cache)
			if err != nil {
				return nil, err
			}

			value, ok := candidate.(map[string]interface{})
			if !ok {
				return nil, ErrNoExample
			}

			maps.Copy(example, value)
		}
		return example, nil
	}

	switch {
	case schema.Type.Is("boolean"):
		return true, nil
	case schema.Type.Is("number"), schema.Type.Is("integer"):
		value := 0.0

		if schema.Min != nil && *schema.Min > value {
			value = *schema.Min
			if schema.ExclusiveMin.IsTrue() {
				if schema.Max != nil {
					// Make the value half way.
					value = (*schema.Min + *schema.Max) / 2.0
				} else {
					value++
				}
			}
		}

		if schema.Max != nil && *schema.Max < value {
			value = *schema.Max
			if schema.ExclusiveMax.IsTrue() {
				if schema.Min != nil {
					// Make the value half way.
					value = (*schema.Min + *schema.Max) / 2.0
				} else {
					value--
				}
			}
		}

		// Fractional multiples (e.g. multipleOf: 0.5, common for prices)
		// are valid JSON Schema. Casting them to int truncates to zero and
		// panics with an integer divide by zero, so use float modulo and
		// only apply positive multiples.
		//
		// The remainder is compared against a rounding-error allowance (see
		// multipleOfNoiseTolerance) so an already-valid value is not nudged.
		// The snap then goes to whichever neighbouring multiple is still
		// inside the schema bounds: rounding up past a maximum (minimum: -1,
		// maximum: -0.25, multipleOf: 0.5) would emit an example the schema
		// rejects, so round down in that case and fail when no multiple fits.
		fitsMax := func(v float64) bool {
			if schema.Max == nil {
				return true
			}
			if schema.ExclusiveMax.IsTrue() {
				return v < *schema.Max
			}
			return v <= *schema.Max
		}
		fitsMin := func(v float64) bool {
			if schema.Min == nil {
				return true
			}
			if schema.ExclusiveMin.IsTrue() {
				return v > *schema.Min
			}
			return v >= *schema.Min
		}
		if schema.MultipleOf != nil && *schema.MultipleOf > 0 && !math.IsInf(*schema.MultipleOf, 0) {
			multipleOf := *schema.MultipleOf
			// Distance to the NEAREST multiple, not the remainder from zero:
			// math.Mod(0.3, 0.1) is ~0.0999 because of representation error, so
			// a valid value one ULP below its divisor must count as a multiple.
			remainder := math.Mod(value, multipleOf)
			if dist := math.Min(math.Abs(remainder), math.Abs(multipleOf-remainder)); dist > multipleOfNoiseTolerance(value) {
				below := math.Floor(value/multipleOf) * multipleOf
				above := below + multipleOf
				switch {
				case fitsMax(above) && fitsMin(above):
					value = above
				case fitsMax(below) && fitsMin(below):
					value = below
				default:
					return nil, ErrNoExample
				}
			}
		}

		if schema.Type.Is("integer") {
			if truncated := math.Trunc(value); truncated != value && schema.MultipleOf != nil && *schema.MultipleOf > 0 {
				// Truncating a fractional candidate can break multipleOf
				// (e.g. type: integer, minimum: 1, multipleOf: 0.3 gives
				// 1.2 -> 1, which is not a multiple of 0.3). Walk up to the
				// next integer that is a multiple and still inside the
				// schema bounds; bounded so a pathological multipleOf cannot
				// loop forever. If nothing fits, there is no valid example:
				// falling back to truncation would emit a value that violates
				// multipleOf or the bounds.
				multipleOf := *schema.MultipleOf
				start := math.Ceil(value)
				for n := start; n < start+1000; n++ {
					if fitsMax(n) && fitsMin(n) && math.Abs(math.Mod(n, multipleOf)) <= multipleOfNoiseTolerance(n) {
						return int(n), nil
					}
				}
				return nil, ErrNoExample
			}
			return int(value), nil
		}
		return value, nil
	case schema.Type.Is("string"):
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
	case schema.Type.Is("array"), schema.Items != nil:
		example := []interface{}{}

		if schema.Items != nil && schema.Items.Value != nil {
			ex, err := openAPIExample(schema.Items.Value, cache)
			if err != nil {
				return nil, fmt.Errorf("can't get example for array item: %+v", err)
			}

			example = append(example, ex)

			for uint64(len(example)) < schema.MinItems {
				example = append(example, ex)
			}
		}
		return example, nil
	case schema.Type.Is("object"), len(schema.Properties) > 0:
		example := map[string]interface{}{}

		for k, v := range schema.Properties {
			if excludeFromMode(v.Value) {
				continue
			}

			ex, err := openAPIExample(v.Value, cache)
			if err == ErrRecursive {
				if isRequired(schema, k) {
					return nil, fmt.Errorf("can't get example for '%s': %+v", k, err)
				}
			} else if err != nil {
				return nil, fmt.Errorf("can't get example for '%s': %+v", k, err)
			} else {
				example[k] = ex
			}
		}

		if schema.AdditionalProperties.Has != nil && schema.AdditionalProperties.Schema != nil {
			addl := schema.AdditionalProperties.Schema.Value

			if !excludeFromMode(addl) {
				ex, err := openAPIExample(addl, cache)
				if err == ErrRecursive {
					// We just won't add this if it's recursive.
				} else if err != nil {
					return nil, fmt.Errorf("can't get example for additional properties: %+v", err)
				} else {
					example["additionalPropertyName"] = ex
				}
			}
		}
		return example, nil
	}
	return nil, ErrNoExample
}

// generateExampleFromSchema creates an example structure from an OpenAPI 3 schema
// object, which is an extended subset of JSON Schema.
//
// https://github.com/OAI/OpenAPI-Specification/blob/master/versions/3.0.1.md#schemaObject
// multipleOfNoiseTolerance returns the rounding-error allowance used when
// deciding whether a remainder of value mod multipleOf is float noise rather
// than a genuine non-multiple: 16 ULPs of the candidate value.
//
// The error scales with value, not with multipleOf: value = q*multipleOf + r,
// so the computed remainder carries at most half a ULP of value from value
// itself plus q*half-ULP(multipleOf); since q = value/multipleOf, the second
// term is (value/multipleOf)*multipleOf*eps/2 = value*eps/2, i.e. again ULP-
// scale relative to value. Tying the allowance to |multipleOf| instead would
// inflate it for huge divisors and hide genuine remainders (value 1 with
// multipleOf 1e16 must still be adjusted).
//
// 16 ULPs has ample margin over that bound while staying far below every
// genuine remainder (1 for value 1000000000001 with multipleOf 2, 1e-13 for
// value 1e-13 with multipleOf 5e-13).
func multipleOfNoiseTolerance(value float64) float64 {
	const ulp = 2.220446049250313e-16 // float64 machine epsilon
	return 16 * ulp * math.Abs(value)
}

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
