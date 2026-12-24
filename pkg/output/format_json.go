package output

import (
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	json "github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// formatJSON formats the output for json based formatting
func (w *StandardWriter) formatJSON(output *ResultEvent) ([]byte, error) {
	// Normalize on the shared event: the exporters that run after the writer
	// (mongo, for one) cannot encode map[interface{}]interface{} values, and
	// this must not depend on -omit-raw. A map already keyed by strings is kept
	// as it is, not copied.
	if len(output.Info.Metadata) > 0 {
		metadata, err := types.ToJSONMap(output.Info.Metadata)
		if err != nil {
			return nil, err
		}
		output.Info.Metadata = metadata
	}
	if len(output.Metadata) > 0 {
		metadata, err := types.ToJSONMap(output.Metadata)
		if err != nil {
			return nil, err
		}
		output.Metadata = metadata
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
