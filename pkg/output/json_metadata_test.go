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

// Two metadata keys that collide once stringified are an error, not one value
// picked by map order. Info.Metadata goes through Info.MarshalJSON, which runs
// the same conversion and keeps that check.
func TestMarshalJSONRejectsCollidingInfoMetadataKeys(t *testing.T) {
	event := &ResultEvent{
		TemplateID: "colliding",
		Info: model.Info{Metadata: map[string]interface{}{
			"nested": map[interface{}]interface{}{1: "a", 1.0: "b"},
		}},
	}

	_, err := json.Marshal(event)
	require.ErrorContains(t, err, "collides after string conversion")
}

// The -jsonl writer normalizes metadata before marshaling, so it must reject
// the same colliding keys instead of letting one overwrite the other.
func TestFormatJSONRejectsCollidingMetadataKeys(t *testing.T) {
	writer := &StandardWriter{json: true, jsonReqResp: true}

	infoEvent := &ResultEvent{
		TemplateID: "colliding",
		Info: model.Info{Metadata: map[string]interface{}{
			"nested": map[interface{}]interface{}{1: "a", 1.0: "b"},
		}},
	}
	_, err := writer.formatJSON(infoEvent)
	require.ErrorContains(t, err, "collides after string conversion")

	metaEvent := &ResultEvent{
		TemplateID: "colliding",
		Metadata: map[string]interface{}{
			"nested": map[interface{}]interface{}{1: "a", 1.0: "b"},
		},
	}
	_, err = writer.formatJSON(metaEvent)
	require.ErrorContains(t, err, "collides after string conversion")
}
