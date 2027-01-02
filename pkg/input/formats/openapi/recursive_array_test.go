package openapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func recursiveSpec(required string) string {
	return `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"http://x.test"}],
"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Node"}}}},"responses":{"200":{"description":"ok"}}}}},
"components":{"schemas":{"Node":{"type":"object",` + required + `"properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/components/schemas/Node"}}}}}}}`
}

func parseRecursive(t *testing.T, spec string) []string {
	t.Helper()
	format := New()
	format.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var bodies []string
	err := format.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		bodies = append(bodies, rr.Request.Method+" "+rr.Request.Body)
		return true
	}, "spec.json")
	require.NoError(t, err)
	return bodies
}

// A tree node holding an optional list of nodes used to drop the whole
// request, because the recursion inside the array was not told apart from a
// real error.
func TestOpenAPIOptionalRecursiveArrayKeepsRequest(t *testing.T) {
	got := parseRecursive(t, recursiveSpec(""))
	require.Len(t, got, 1, "the request must still be generated")
	require.Contains(t, got[0], `"name"`)
}

// A required list of the same node cannot be built, so there is no request.
func TestOpenAPIRequiredRecursiveArrayStillSkipped(t *testing.T) {
	require.Empty(t, parseRecursive(t, recursiveSpec(`"required":["children"],`)))
}

func bodyOfTop(t *testing.T, version, schemas string) map[string]interface{} {
	t.Helper()
	spec := `{"openapi":"` + version + `","info":{"title":"t","version":"1"},"servers":[{"url":"http://x.test"}],
"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Top"}}}},"responses":{"200":{"description":"ok"}}}}},
"components":{"schemas":{` + schemas + `}}}`
	got := parseRecursive(t, spec)
	require.Len(t, got, 1, "the request must be generated")
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(got[0], "POST ")), &body))
	return body
}

// Properties declared next to allOf, oneOf or anyOf are part of the body.
func TestOpenAPIPropertiesBesideCombinators(t *testing.T) {
	base := `"Base":{"type":"object","properties":{"a":{"type":"string"}}},`
	for name, top := range map[string]string{
		"allOf": `"Top":{"allOf":[{"$ref":"#/components/schemas/Base"}],"properties":{"extra":{"type":"integer"}}}`,
		"oneOf": `"Top":{"oneOf":[{"$ref":"#/components/schemas/Base"}],"properties":{"extra":{"type":"integer"}}}`,
		"anyOf": `"Top":{"anyOf":[{"$ref":"#/components/schemas/Base"}],"properties":{"extra":{"type":"integer"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := bodyOfTop(t, "3.0.0", base+top)
			require.Contains(t, body, "a")
			require.Contains(t, body, "extra")
		})
	}
}

// OpenAPI 3.1 lists types, as in ["string", "null"]; the property used to make
// the whole request unbuildable.
func TestOpenAPITypeList(t *testing.T) {
	body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"n":{"type":["string","null"]},"i":{"type":["null","integer"]}}}`)
	require.Equal(t, "string", body["n"])
	require.EqualValues(t, 0, body["i"])
}

// An exclusive bound is not a valid value: 0 is not above an exclusive minimum of 0.
func TestOpenAPIExclusiveBoundAtZero(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"lo":{"type":"integer","minimum":0,"exclusiveMinimum":true},"hi":{"type":"integer","maximum":0,"exclusiveMaximum":true}}}`)
	require.Greater(t, body["lo"], float64(0))
	require.Less(t, body["hi"], float64(0))
}

// A required recursive array shared by two properties must not turn into null
// the second time the schema is looked up: the request cannot be built.
func TestOpenAPISharedRecursiveRequiredArrayIsNotNull(t *testing.T) {
	spec := `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"http://x.test"}],
"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Top"}}}},"responses":{"200":{"description":"ok"}}}}},
"components":{"schemas":{
"Node":{"type":"object","properties":{"name":{"type":"string"},"children":{"$ref":"#/components/schemas/NodeList"}}},
"NodeList":{"type":"array","items":{"$ref":"#/components/schemas/Node"}},
"Top":{"type":"object","required":["list"],"properties":{"node":{"$ref":"#/components/schemas/Node"},"list":{"$ref":"#/components/schemas/NodeList"}}}}}}`
	for _, body := range parseRecursive(t, spec) {
		require.NotContains(t, body, `"list":null`)
	}
}

// The example of the combined schemas wins over an own property of the same name.
func TestOpenAPICombinedExampleWinsOverOwnProperty(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Cat":{"type":"object","properties":{"petType":{"type":"string","enum":["cat"]}}},"Top":{"oneOf":[{"$ref":"#/components/schemas/Cat"}],"properties":{"petType":{"type":"string"},"extra":{"type":"integer"}}}`)
	require.Equal(t, "cat", body["petType"])
	require.Contains(t, body, "extra")
}

// Own properties are kept when the first oneOf candidate is not an object.
func TestOpenAPIOwnPropertiesWithScalarFirstCandidate(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Obj":{"type":"object","properties":{"a":{"type":"string"}}},"Top":{"oneOf":[{"type":"string"},{"$ref":"#/components/schemas/Obj"}],"properties":{"extra":{"type":"integer"}}}`)
	require.Contains(t, body, "a")
	require.Contains(t, body, "extra")
}

// A fractional multipleOf used to divide by zero.
func TestOpenAPIFractionalMultipleOf(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"n":{"type":"number","multipleOf":0.5,"minimum":0.2},"i":{"type":"integer","multipleOf":2.5,"minimum":1}}}`)
	n := body["n"].(float64)
	require.GreaterOrEqual(t, n, 0.2)
	require.InDelta(t, 0, n/0.5-float64(int(n/0.5+0.5)), 1e-9, "a multiple of 0.5")
	i := body["i"].(float64)
	require.GreaterOrEqual(t, i, float64(1))
	require.Equal(t, float64(int(i)), i)
	require.InDelta(t, 0, i/2.5-float64(int(i/2.5+0.5)), 1e-9, "a whole multiple of 2.5")
}

// Integers stay inside exclusive bounds such as (0, 1], where half way is 0.5.
func TestOpenAPIIntegerInsideExclusiveBounds(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Top":{"type":"object","properties":{"a":{"type":"integer","minimum":0,"exclusiveMinimum":true,"maximum":1}}}`)
	require.EqualValues(t, 1, body["a"])
}

// OpenAPI 3.1 gives the exclusive bounds as numbers.
func TestOpenAPINumericExclusiveBounds(t *testing.T) {
	body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"lo":{"type":"integer","exclusiveMinimum":5},"hi":{"type":"integer","exclusiveMaximum":-5},"both":{"type":"number","exclusiveMinimum":0,"exclusiveMaximum":1}}}`)
	require.Greater(t, body["lo"], float64(5))
	require.Less(t, body["hi"], float64(-5))
	require.Greater(t, body["both"], float64(0))
	require.Less(t, body["both"], float64(1))
}

// With allOf, a later schema does not replace a value that fits both.
func TestOpenAPIAllOfKeepsTheFirstValueOfOverlappingFields(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `"Cat":{"type":"object","properties":{"petType":{"type":"string","enum":["cat"]}}},"Pet":{"type":"object","properties":{"petType":{"type":"string"}}},"Top":{"allOf":[{"$ref":"#/components/schemas/Cat"},{"$ref":"#/components/schemas/Pet"}]}`)
	require.Equal(t, "cat", body["petType"])
}

func specWithSchemas(schemas string) string {
	return `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"http://x.test"}],
"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Top"}}}},"responses":{"200":{"description":"ok"}}}}},
"components":{"schemas":{` + schemas + `}}}`
}

// The required list is built whichever property is visited first: a recursion
// seen while Node was being built must not be remembered for later lookups.
func TestOpenAPIRecursionIsNotRememberedPastItsAncestor(t *testing.T) {
	got := parseRecursive(t, specWithSchemas(`
"Node":{"type":"object","properties":{"name":{"type":"string"},"children":{"$ref":"#/components/schemas/NodeList"}}},
"NodeList":{"type":"array","items":{"$ref":"#/components/schemas/Node"}},
"Top":{"type":"object","required":["list"],"properties":{"node":{"$ref":"#/components/schemas/Node"},"list":{"$ref":"#/components/schemas/NodeList"}}}`))
	require.Len(t, got, 1, "the request with the required list must be generated")
	require.Contains(t, got[0], `"list":[`)
}

// An optional recursive array is omitted when the item has a required
// back-reference, instead of failing the whole request.
func TestOpenAPIOptionalRecursiveArrayWithRequiredBackReference(t *testing.T) {
	got := parseRecursive(t, specWithSchemas(`
"Top":{"type":"object","properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/components/schemas/Edge"}}}},
"Edge":{"type":"object","required":["parent"],"properties":{"parent":{"$ref":"#/components/schemas/Top"}}}`))
	require.Len(t, got, 1, "the request must be generated without the optional children")
	require.Contains(t, got[0], `"name"`)
}

// Overlapping fields get a value that fits every schema that declares them,
// whichever one lists the enum.
func TestOpenAPIOverlappingFieldsFitEverySchema(t *testing.T) {
	cat := `"Cat":{"type":"object","properties":{"petType":{"type":"string","enum":["cat"]}}},`
	pet := `"Pet":{"type":"object","properties":{"petType":{"type":"string"}}},`
	for name, top := range map[string]string{
		"allOf free string first": `"Top":{"allOf":[{"$ref":"#/components/schemas/Pet"},{"$ref":"#/components/schemas/Cat"}]}`,
		"allOf enum first":        `"Top":{"allOf":[{"$ref":"#/components/schemas/Cat"},{"$ref":"#/components/schemas/Pet"}]}`,
		"own string, enum oneOf":  `"Top":{"oneOf":[{"$ref":"#/components/schemas/Cat"}],"properties":{"petType":{"type":"string"}}}`,
		"own enum, free oneOf":    `"Top":{"oneOf":[{"$ref":"#/components/schemas/Pet"}],"properties":{"petType":{"type":"string","enum":["cat"]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, "cat", bodyOfTop(t, "3.0.0", cat+pet+top)["petType"])
		})
	}
}

// A type list that allows both number and integer keeps fractional bounds.
func TestOpenAPINumberOrIntegerTypeKeepsFractionalBounds(t *testing.T) {
	body := bodyOfTop(t, "3.1.0", `"Top":{"type":"object","properties":{"n":{"type":["number","integer"],"minimum":0.25,"maximum":0.75},"i":{"type":"integer","minimum":0.25,"maximum":2.5}}}`)
	require.GreaterOrEqual(t, body["n"], 0.25)
	require.LessOrEqual(t, body["n"], 0.75)
	require.EqualValues(t, 1, body["i"], "integer-only stays whole")
}

// An alternative of oneOf that was not selected must not veto the value that
// fits the parent and the selected one.
func TestOpenAPIUnselectedAlternativeDoesNotVetoOwnValue(t *testing.T) {
	body := bodyOfTop(t, "3.0.0", `
"Cat":{"type":"object","required":["kind"],"properties":{"petType":{"type":"string"},"kind":{"type":"string","enum":["cat"]}}},
"Dog":{"type":"object","required":["kind"],"properties":{"petType":{"type":"string","enum":["dog"]},"kind":{"type":"string","enum":["dog"]}}},
"Top":{"oneOf":[{"$ref":"#/components/schemas/Cat"},{"$ref":"#/components/schemas/Dog"}],"properties":{"petType":{"type":"string","enum":["cat"]}}}`)
	require.Equal(t, "cat", body["kind"])
	require.Equal(t, "cat", body["petType"])
}
