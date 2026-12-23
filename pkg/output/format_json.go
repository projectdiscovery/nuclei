package output

import (
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	json "github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// formatJSON formats the output for json based formatting
func (w *StandardWriter) formatJSON(output *ResultEvent) ([]byte, error) {
	// Normalize on the shared event: the exporters that run after the writer
	// (mongo, for one) cannot encode map[interface{}]interface{} values, and
	// this must not depend on -omit-raw. ToJSONMap is the conversion
	// MarshalJSON uses, so a key that collides once stringified is an error and
	// a .nan or .inf in metadata becomes text instead of failing the result.
	if len(output.Info.Metadata) > 0 {
		converted, err := types.ToJSONMap(output.Info.Metadata)
		if err != nil {
			return nil, err
		}
		output.Info.Metadata = converted
	}
	if len(output.Metadata) > 0 {
		converted, err := types.ToJSONMap(output.Metadata)
		if err != nil {
			return nil, err
		}
		output.Metadata = converted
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
	// Encode the fields directly instead of through ResultEvent.MarshalJSON,
	// which would convert the metadata normalized above a second time and
	// encode the whole event into its own buffer for the encoder to copy again.
	// Anything MarshalJSON adds must be mirrored here;
	// TestFormatJSONMatchesMarshalJSON checks that the two agree.
	type plainResultEvent ResultEvent
	return json.Marshal((*plainResultEvent)(output))
}

