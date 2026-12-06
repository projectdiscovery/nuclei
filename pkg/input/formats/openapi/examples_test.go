package openapi

import (
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func numberType() *openapi3.Types {
	t := &openapi3.Types{}
	_ = t.UnmarshalJSON([]byte(`"number"`))
	return t
}

func integerType() *openapi3.Types {
	t := &openapi3.Types{}
	_ = t.UnmarshalJSON([]byte(`"integer"`))
	return t
}

// Fractional multipleOf values (e.g. 0.5 for prices) are valid JSON Schema.
// The example generator used to truncate them to int, producing a modulo by
// zero and a panic. Every case here must generate an example without panicking.
func TestGenerateExampleFromSchemaFractionalMultipleOf(t *testing.T) {
	multipleOf := 0.5
	minimum := 1.25

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, float64(0), example)

	schemaWithMin := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err = generateExampleFromSchema(schemaWithMin)
	require.NoError(t, err)
	require.Equal(t, 1.5, example)
}

// Integer multiples must keep rounding up to the next multiple of the schema.
func TestGenerateExampleFromSchemaIntegerMultipleOf(t *testing.T) {
	multipleOf := 3.0
	minimum := 4.0

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, float64(6), example)
}

// A value that is already a multiple of multipleOf within floating-point
// rounding error (math.Mod(6, 1.2) is ~2.2e-16) must not be nudged, or it can
// break other bounds (maximum: 6 here).
func TestGenerateExampleFromSchemaExactMultipleNotAdvanced(t *testing.T) {
	multipleOf := 1.2
	minimum := 6.0
	maximum := 6.0

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
		Max:        &maximum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, float64(6), example)
}

// A huge divisor must not mask a genuine remainder: value 1 with multipleOf
// 1e16 has remainder 1, which is far above the float-noise allowance, so the
// example must become the next multiple (1e16), not stay at 1.
func TestGenerateExampleFromSchemaHugeDivisorAdjusted(t *testing.T) {
	multipleOf := 1e16
	minimum := 1.0

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 1e16, example)
}

// Snapping to the next multiple must stay inside the schema bounds: with
// minimum -1, maximum -0.25 and multipleOf 0.5 the nearest multiple above the
// clamped value (-0.25) is 0, which the maximum rejects, so the generator must
// round down to -0.5 instead of emitting an out-of-range example.
func TestGenerateExampleFromSchemaNegativeRangeRespectsMaximum(t *testing.T) {
	multipleOf := 0.5
	minimum := -1.0
	maximum := -0.25

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
		Max:        &maximum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, -0.5, example)
}

// A genuine non-multiple remainder must be adjusted at large magnitudes too:
// minimum 1000000000001 with multipleOf 2 has remainder 1, which is far above
// the float-noise allowance, so the example must become the next even number.
func TestGenerateExampleFromSchemaLargeValueOddMultipleOfTwoAdjusted(t *testing.T) {
	multipleOf := 2.0
	minimum := 1000000000001.0

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 1000000000002.0, example)
}

// ...and at tiny magnitudes: minimum 1e-13 with multipleOf 5e-13 has remainder
// 1e-13, which is still far above the noise allowance, so the example must
// become the next multiple.
func TestGenerateExampleFromSchemaTinyValueAdjusted(t *testing.T) {
	multipleOf := 5e-13
	minimum := 1e-13

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 5e-13, example)
}

// A genuine non-multiple remainder must still be adjusted even when the
// tolerance scales with the value: minimum 1 with multipleOf 2000000000 has
// remainder 1, which is not rounding noise, so the example must become 2e9.
func TestGenerateExampleFromSchemaHugeMultipleOfAdjusted(t *testing.T) {
	multipleOf := 2000000000.0
	minimum := 1.0

	schema := &openapi3.Schema{
		Type:       numberType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 2000000000.0, example)
}

// type: integer with a fractional multipleOf must return an integer that is
// still a multiple (e.g. 3 for multipleOf: 0.3), not a truncated candidate
// like 1 that violates the constraint.
func TestGenerateExampleFromSchemaIntegerWithFractionalMultipleOf(t *testing.T) {
	multipleOf := 0.3
	minimum := 1.0

	schema := &openapi3.Schema{
		Type:       integerType(),
		MultipleOf: &multipleOf,
		Min:        &minimum,
	}
	example, err := generateExampleFromSchema(schema)
	require.NoError(t, err)
	require.Equal(t, 3, example)
}

// End-to-end: a spec whose request body contains a fractional multipleOf
// must produce a request instead of crashing the process (body example
// generation runs regardless of skip-format-validation).
func TestParseSpecWithFractionalMultipleOfParameter(t *testing.T) {
	spec := `
openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /products:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                price:
                  type: number
                  multipleOf: 0.5
      responses: {"200": {description: ok}}
`
	var got []*types.RequestResponse
	err := New().Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		got = append(got, rr)
		return true
	}, "spec.yaml")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotNil(t, got[0].Request)
	require.Contains(t, got[0].Request.Body, "price")
}
