package output

import (
	"fmt"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	json "github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// formatJSON formats the output for json based formatting
func (w *StandardWriter) formatJSON(output *ResultEvent) ([]byte, error) {
	// Normalize on the shared event: the exporters that run after the writer
	// (mongo, for one) cannot encode map[interface{}]interface{} values, and
	// this must not depend on -omit-raw.
	if len(output.Info.Metadata) > 0 {
		if _, err := types.ToJSONMap(output.Info.Metadata); err != nil {
			return nil, err
		}
		output.Info.Metadata = sanitizeMetadataForJSON(output.Info.Metadata)
	}
	if len(output.Metadata) > 0 {
		if _, err := types.ToJSONMap(output.Metadata); err != nil {
			return nil, err
		}
		output.Metadata = sanitizeMetadataForJSON(output.Metadata)
	}
	if !w.jsonReqResp { // don't show request-response in json if not asked
		// The event is shared with the issue trackers and exporters that run
		// after the writer, so only the encoded copy may lose them.
		trimmed := *output
		trimmed.Request = ""
		trimmed.Response = ""
		// the curl command is a rendering of the raw request, headers and all
		trimmed.CURLCommand = ""
		output = &trimmed
	}
	return json.Marshal(output)
}

// sanitizeMetadataForJSON normalizes any map[interface{}]interface{} or nested
// collections in metadata to map[string]interface{}, ensuring JSON encoders
// (such as sonic or standard encoding/json) can serialize them without error (#7971).
func sanitizeMetadataForJSON(m map[string]interface{}) map[string]interface{} {
	if len(m) == 0 {
		return m
	}
	// Metadata that is already keyed by strings needs no copy: the walk only
	// looks for a map keyed by something else, and the record keeps the map the
	// template wrote instead of a deep copy of it per result.
	if !needsSanitizing(m) {
		return m
	}
	sanitized := sanitizeJSONValue(m)
	if res, ok := sanitized.(map[string]interface{}); ok {
		return res
	}
	return m
}

// needsSanitizing reports whether a value holds a map keyed by anything other
// than a string, at any depth. It allocates nothing.
func needsSanitizing(v interface{}) bool {
	switch typed := v.(type) {
	case map[interface{}]interface{}:
		return true
	case map[string]interface{}:
		for _, value := range typed {
			if needsSanitizing(value) {
				return true
			}
		}
	case []interface{}:
		for _, value := range typed {
			if needsSanitizing(value) {
				return true
			}
		}
	}
	return false
}

func sanitizeJSONValue(v interface{}) interface{} {
	switch typed := v.(type) {
	case map[interface{}]interface{}:
		converted := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			converted[fmt.Sprint(k)] = sanitizeJSONValue(val)
		}
		return converted
	case map[string]interface{}:
		converted := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			converted[k] = sanitizeJSONValue(val)
		}
		return converted
	case []interface{}:
		converted := make([]interface{}, len(typed))
		for i, val := range typed {
			converted[i] = sanitizeJSONValue(val)
		}
		return converted
	default:
		return v
	}
}
