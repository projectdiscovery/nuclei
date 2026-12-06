package openapi

import (
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/require"
)

func stringType() *openapi3.Types {
	t := &openapi3.Types{}
	_ = t.UnmarshalJSON([]byte(`"string"`))
	return t
}

// --- CodeRabbit round 6 ---------------------------------------------------------------

// A valid multiple sitting just below a bound: math.Mod(0.3, 0.1) is ~0.0999
// (one ULP below the divisor), which is "near multipleOf", not "near zero".
// The value satisfies every constraint and must be kept.
func TestGenerateExampleFromSchemaExactMultipleJustBelowBoundKept(t *testing.T) {
	multipleOf, minimum, maximum := 0.1, 0.3, 0.3

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
		Max:        &maximum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 0.3, example)
}

// type: integer with a maximum: the integer search must respect the bounds.
// 3 is the first integer multiple of 0.3 above 1, but it exceeds maximum 2,
// and no integer in [1, 2] is a multiple of 0.3.
func TestGenerateExampleFromSchemaIntegerSearchRespectsMaximum(t *testing.T) {
	multipleOf, minimum, maximum := 0.3, 1.0, 2.0

	schema := &openapi3.Schema{
		Type:       integerType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
		Max:        &maximum,
	}
	example, err := generateExampleFromSchema(schema)
	require.ErrorIs(t, err, ErrNoExample)
	require.Nil(t, example)
}

// The unbounded integer case must keep returning 3.
func TestGenerateExampleFromSchemaIntegerSearchUnboundedStillWorks(t *testing.T) {
	multipleOf, minimum := 0.3, 1.0

	schema := &openapi3.Schema{
		Type:       integerType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 3, example)
}

// No integer up to the search limit is a multiple of 0.10001 (the snap
// yields 1.0001, and the search must not silently fall back to truncation:
// 1 is not a multiple of 0.10001 either).
func TestGenerateExampleFromSchemaIntegerSearchExhaustedIsError(t *testing.T) {
	multipleOf, minimum := 0.10001, 1.0

	schema := &openapi3.Schema{
		Type:       integerType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.ErrorIs(t, err, ErrNoExample)
	require.Nil(t, example)
}

// noValidMultipleSchema has no valid example: every multiple of 4 lies
// outside [1, 2].
func noValidMultipleSchema() *openapi3.Schema {
	multipleOf, minimum, maximum := 4.0, 1.0, 2.0
	return &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
		Max:        &maximum,
	}
}

// Sanity check for the cache test: the schema fails on a fresh cache and a
// plain string schema succeeds on a fresh cache. If either stops holding, the
// cache test no longer measures what it claims to.
func TestOpenAPIExampleFixturesBehave(t *testing.T) {
	ex, err := openAPIExample(noValidMultipleSchema(), map[*openapi3.Schema]*cachedSchema{})
	require.ErrorIs(t, err, ErrNoExample)
	require.Nil(t, ex)

	ex, err = openAPIExample(&openapi3.Schema{Type: stringType()}, map[*openapi3.Schema]*cachedSchema{})
	require.NoError(t, err)
	require.Equal(t, "string", ex)
}

// A failed schema must not be cached as a nil success. The anyOf uses the
// failing schema twice before a valid sibling: if the first failure were
// cached, the second visit would return (nil, nil), the loop would stop there
// and the string fallback would never be reached.
func TestOpenAPIExampleFailedSchemaNotCachedAsNil(t *testing.T) {
	failing := noValidMultipleSchema()
	root := &openapi3.Schema{
		AnyOf: openapi3.SchemaRefs{
			openapi3.NewSchemaRef("", failing),
			openapi3.NewSchemaRef("", failing),
			openapi3.NewSchemaRef("", &openapi3.Schema{Type: stringType()}),
		},
	}
	example, err := openAPIExample(root, map[*openapi3.Schema]*cachedSchema{})
	require.NoError(t, err)
	require.Equal(t, "string", example)
}

// A schema that succeeds must still be served from the cache (one entry).
func TestOpenAPIExampleSuccessfulSchemaIsCached(t *testing.T) {
	shared := &openapi3.Schema{Type: stringType()}
	cache := map[*openapi3.Schema]*cachedSchema{}
	a, err := openAPIExample(shared, cache)
	require.NoError(t, err)
	b, err := openAPIExample(shared, cache)
	require.NoError(t, err)
	require.Equal(t, a, b)
	require.Len(t, cache, 1)
}
