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
