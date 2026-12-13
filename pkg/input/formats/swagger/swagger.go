package swagger

import (
	"fmt"
	"io"
	"maps"
	"path"
	"slices"

	"github.com/getkin/kin-openapi/openapi2"
	"github.com/getkin/kin-openapi/openapi2conv"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats/openapi"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"gopkg.in/yaml.v3"
)

// SwaggerFormat is a Swagger Schema File parser
type SwaggerFormat struct {
	opts formats.InputFormatOptions
}

// New creates a new Swagger format parser
func New() *SwaggerFormat {
	return &SwaggerFormat{}
}

var _ formats.Format = &SwaggerFormat{}

// Name returns the name of the format
func (j *SwaggerFormat) Name() string {
	return "swagger"
}

func (j *SwaggerFormat) SetOptions(options formats.InputFormatOptions) {
	j.opts = options
}

// Parse parses the input and calls the provided callback
// function for each RawRequest it discovers.
func (j *SwaggerFormat) Parse(input io.Reader, resultsCb formats.ParseReqRespCallback, filePath string) error {
	schemav2 := &openapi2.T{}
	input = formats.SkipByteOrderMark(input)
	ext := path.Ext(filePath)
	var err error
	if ext == ".yaml" || ext == ".yml" {
		var data []byte
		data, err = io.ReadAll(input)
		if err != nil {
			return errors.Wrap(err, "could not read data file")
		}
		err = decodeYAML(data, schemav2)
	} else {
		err = json.NewDecoder(input).Decode(schemav2)
	}
	if err != nil {
		return errors.Wrap(err, "could not decode openapi 2.0 schema")
	}
	dropNullEntries(schemav2)
	schema, err := openapi2conv.ToV3(schemav2)
	if err != nil {
		return errors.Wrap(err, "could not convert openapi 2.0 schema to 3.0")
	}
	applyCollectionFormats(schemav2, schema)
	loader := openapi3.NewLoader()
	err = loader.ResolveRefsIn(schema, nil)
	if err != nil {
		return errors.Wrap(err, "could not resolve openapi schema references")
	}
	return openapi.GenerateRequestsFromSchema(schema, j.opts, resultsCb)
}

// dropNullEntries removes null entries from the maps and lists of a decoded
// OpenAPI 2.0 document. A null value such as `paths: {/x: }` or an empty list
// item under `parameters:` decodes to a nil pointer, which openapi2conv.ToV3
// dereferences without checking.
func dropNullEntries(doc *openapi2.T) {
	maps.DeleteFunc(doc.Paths, func(_ string, v *openapi2.PathItem) bool { return v == nil })
	maps.DeleteFunc(doc.Parameters, func(_ string, v *openapi2.Parameter) bool { return v == nil })
	dropNullResponses(doc.Responses)
	for _, pathItem := range doc.Paths {
		pathItem.Parameters = slices.DeleteFunc(pathItem.Parameters, func(v *openapi2.Parameter) bool { return v == nil })
		for _, op := range pathItem.Operations() {
			op.Parameters = slices.DeleteFunc(op.Parameters, func(v *openapi2.Parameter) bool { return v == nil })
			dropNullResponses(op.Responses)
		}
	}
}

// dropNullResponses removes null responses, and null headers of the remaining
// responses, which openapi2conv.ToV3Response also dereferences.
func dropNullResponses(responses map[string]*openapi2.Response) {
	maps.DeleteFunc(responses, func(_ string, v *openapi2.Response) bool { return v == nil })
	for _, response := range responses {
		maps.DeleteFunc(response.Headers, func(_ string, v *openapi2.Header) bool { return v == nil })
	}
}

func decodeYAML(data []byte, target interface{}) error {
	var value interface{}
	if err := yaml.Unmarshal(data, &value); err != nil {
		return err
	}

	jsonData, err := json.Marshal(normalizeYAMLValue(value))
	if err != nil {
		return err
	}
	return json.Unmarshal(jsonData, target)
}

func normalizeYAMLValue(value interface{}) interface{} {
	switch value := value.(type) {
	case map[interface{}]interface{}:
		normalized := make(map[string]interface{}, len(value))
		for key, item := range value {
			normalized[fmt.Sprint(key)] = normalizeYAMLValue(item)
		}
		return normalized
	case map[string]interface{}:
		normalized := make(map[string]interface{}, len(value))
		for key, item := range value {
			normalized[key] = normalizeYAMLValue(item)
		}
		return normalized
	case []interface{}:
		for i, item := range value {
			value[i] = normalizeYAMLValue(item)
		}
	}
	return value
}

// applyCollectionFormats carries the Swagger 2.0 collectionFormat of query
// array parameters onto the converted v3 parameters. openapi2conv drops the
// field, which leaves every array at the OpenAPI 3 default of repeated keys
// while the Swagger 2.0 default is csv. The tsv format has no OpenAPI 3
// style and is left untouched.
//
// A parameter that is a $ref to the top-level parameters carries no
// collectionFormat of its own, and openapi2conv turns it into a ref to
// components.parameters, so the format is read from its definition instead.
func applyCollectionFormats(doc *openapi2.T, schema *openapi3.T) {
	if schema.Components != nil {
		for name, v2param := range doc.Parameters {
			if v3param := schema.Components.Parameters[name]; v3param != nil && v3param.Value != nil {
				applyCollectionFormatToParameter(v2param, v3param.Value)
			}
		}
	}
	for pathName, pathItem := range doc.Paths {
		converted := schema.Paths.Find(pathName)
		if converted == nil {
			continue
		}
		applyCollectionFormat(pathItem.Parameters, converted.Parameters)
		for method, operation := range pathItem.Operations() {
			applyCollectionFormat(operation.Parameters, converted.GetOperation(method).Parameters)
		}
	}
}

func applyCollectionFormat(v2params []*openapi2.Parameter, v3params openapi3.Parameters) {
	for _, v2param := range v2params {
		for _, ref := range v3params {
			// a $ref entry has no name on the v2 side (ResolveRefsIn already pointed
			// Value at the component), so the name check below never matches it
			if ref != nil && ref.Value != nil && v2param != nil && ref.Value.Name == v2param.Name && ref.Value.In == v2param.In {
				applyCollectionFormatToParameter(v2param, ref.Value)
			}
		}
	}
}

// applyCollectionFormatToParameter sets the style and explode of a converted
// query array parameter from the collectionFormat of its Swagger 2.0 original.
func applyCollectionFormatToParameter(v2param *openapi2.Parameter, v3param *openapi3.Parameter) {
	if v2param == nil || v2param.Type == nil || !v2param.Type.Is("array") || v2param.In != "query" {
		return
	}
	if style, explode, ok := collectionFormatStyle(v2param.CollectionFormat); ok {
		v3param.Style = style
		v3param.Explode = &explode
	}
}

// collectionFormatStyle maps a Swagger 2.0 collectionFormat to an OpenAPI 3
// style and explode pair.
func collectionFormatStyle(format string) (string, bool, bool) {
	switch format {
	case "", "csv":
		return openapi3.SerializationForm, false, true
	case "ssv":
		return openapi3.SerializationSpaceDelimited, false, true
	case "pipes":
		return openapi3.SerializationPipeDelimited, false, true
	case "multi":
		return openapi3.SerializationForm, true, true
	}
	return "", false, false
}
