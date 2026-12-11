package output

import (
	"math"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
)

// A template can write .nan or .inf in its metadata, and YAML decodes those to
// a float the JSON encoder rejects. The markdown report already keeps such a
// value as text (format.jsonSafeFloat); the JSON output must not lose the whole
// result instead, which is what -jsonl does when encoding fails.
func TestMarshalJSONKeepsNonFiniteMetadata(t *testing.T) {
	event := &ResultEvent{
		TemplateID: "non-finite",
		Metadata: map[string]interface{}{
			"score":  math.NaN(),
			"ratio":  math.Inf(1),
			"nested": map[string]interface{}{"floor": math.Inf(-1)},
		},
		Info: model.Info{Metadata: map[string]interface{}{"confidence": math.NaN()}},
	}

	data, err := json.Marshal(event)
	require.NoError(t, err, "non-finite metadata must not fail the encoder")
	require.Contains(t, string(data), `"score":"NaN"`)
	require.Contains(t, string(data), `"ratio":"+Inf"`)
	require.Contains(t, string(data), `"floor":"-Inf"`)
	require.Contains(t, string(data), `"confidence":"NaN"`)
}

// The same event through the -jsonl writer, which is what a scan writes.
func TestFormatJSONKeepsNonFiniteMetadata(t *testing.T) {
	event := &ResultEvent{TemplateID: "non-finite", Metadata: map[string]interface{}{"score": math.NaN()}}

	writer := &StandardWriter{json: true, jsonReqResp: true}
	data, err := writer.formatJSON(event)
	require.NoError(t, err)
	require.Contains(t, string(data), `"score":"NaN"`)
}
