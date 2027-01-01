package protocols

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/stretchr/testify/require"
)

// iterateAllRequest is the smallest Request that MakeDefaultResultEvent can
// build events from.
type iterateAllRequest struct{}

func (iterateAllRequest) Compile(*ExecutorOptions) error { return nil }
func (iterateAllRequest) Requests() int                  { return 1 }
func (iterateAllRequest) GetID() string                  { return "" }
func (iterateAllRequest) Match(map[string]interface{}, *matchers.Matcher) (bool, []string) {
	return false, nil
}
func (iterateAllRequest) Extract(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
	return nil
}
func (iterateAllRequest) ExecuteWithResults(*contextargs.Context, output.InternalEvent, output.InternalEvent, OutputEventCallback) error {
	return nil
}
func (iterateAllRequest) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID:       "ldap-users",
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
	}
}
func (r iterateAllRequest) MakeResultEvent(wrapped *output.InternalWrappedEvent) []*output.ResultEvent {
	return MakeDefaultResultEvent(r, wrapped)
}
func (iterateAllRequest) GetCompiledOperators() []*operators.Operators { return nil }
func (iterateAllRequest) Type() templateTypes.ProtocolType {
	return templateTypes.JavascriptProtocol
}

// Each non-empty iterated group becomes its own result event carrying that
// element's values, plus the values extracted outside the iteration. Empty
// groups produce no event.
func TestMakeDefaultResultEventIteratedExtracts(t *testing.T) {
	wrapped := &output.InternalWrappedEvent{
		InternalEvent: output.InternalEvent{},
		OperatorsResult: &operators.Result{
			Extracted: true,
			Extracts: map[string][]string{
				"ad-users": {"Name: Alice", "SAM: alice", "Name: Bob", "SAM: bob"},
			},
			OutputExtracts:        []string{"Name: Alice", "SAM: alice", "Name: Bob", "SAM: bob", "domain: example"},
			IteratedExtracts:      [][]string{{"Name: Alice", "SAM: alice"}, nil, {"Name: Bob", "SAM: bob"}},
			IteratedExtractorName: "ad-users",
			Operators:             &operators.Operators{},
		},
	}

	events := MakeDefaultResultEvent(iterateAllRequest{}, wrapped)
	require.Len(t, events, 2)
	require.Equal(t, []string{"Name: Alice", "SAM: alice", "domain: example"}, events[0].ExtractedResults)
	require.Equal(t, []string{"Name: Bob", "SAM: bob", "domain: example"}, events[1].ExtractedResults)
	require.Equal(t, "ad-users", events[0].ExtractorName)
	require.Equal(t, "ad-users", events[1].ExtractorName)
}

// A json extractor whose part holds a slice of structs reads it as JSON
// instead of Go's %v form, which no jq query can parse.
func TestMakeDefaultExtractFuncJSONOverStructSlicePart(t *testing.T) {
	type adUser struct {
		Name string `json:"name"`
	}
	extractor := &extractors.Extractor{
		Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
		Part: "users",
		JSON: []string{".[] | .name"},
	}
	require.NoError(t, extractor.CompileExtractors())

	data := map[string]interface{}{"users": []adUser{{Name: "Alice"}, {Name: "Bob"}}}
	require.Equal(t,
		map[string]struct{}{"Alice": {}, "Bob": {}},
		MakeDefaultExtractFunc(data, extractor))
}

// A shared extract that equals one group's value is still carried into
// every per-element event, once per event, because shared values are
// tracked by origin rather than derived by value.
func TestMakeDefaultResultEventSharedExtractEqualToGroupValue(t *testing.T) {
	wrapped := &output.InternalWrappedEvent{
		InternalEvent: output.InternalEvent{},
		OperatorsResult: &operators.Result{
			Extracted: true,
			Extracts: map[string][]string{
				"ad-users": {"Alice", "Bob"},
				"domain":   {"Alice"},
			},
			OutputExtracts:        []string{"Alice", "Bob"},
			IteratedExtracts:      [][]string{{"Alice"}, {"Bob"}},
			IteratedExtractorName: "ad-users",
			SharedExtracts:        []string{"Alice"},
			Operators:             &operators.Operators{},
		},
	}

	events := MakeDefaultResultEvent(iterateAllRequest{}, wrapped)
	require.Len(t, events, 2)
	require.Equal(t, []string{"Alice"}, events[0].ExtractedResults)
	require.Equal(t, []string{"Bob", "Alice"}, events[1].ExtractedResults)
}

// A json extractor whose part holds raw bytes (a javascript module
// returning []byte) reads the bytes as the JSON document they are,
// instead of a base64 encoding of them.
func TestMakeDefaultExtractFuncJSONOverByteSlicePart(t *testing.T) {
	extractor := &extractors.Extractor{
		Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
		Part: "response",
		JSON: []string{".name"},
	}
	require.NoError(t, extractor.CompileExtractors())

	data := map[string]interface{}{"response": []byte(`{"name":"Alice"}`)}
	require.Equal(t,
		map[string]struct{}{"Alice": {}},
		MakeDefaultExtractFunc(data, extractor))
}
