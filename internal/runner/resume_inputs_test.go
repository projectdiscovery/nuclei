package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	inputtypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	mapsutil "github.com/projectdiscovery/utils/maps"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// inputsProvider is a fixed input list.
type inputsProvider struct {
	provider.InputProvider

	inputs []string
}

func (p *inputsProvider) Count() int64 { return int64(len(p.inputs)) }
func (p *inputsProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	for _, input := range p.inputs {
		value := contextargs.NewMetaInput()
		value.Input = input
		if !callback(value) {
			return
		}
	}
}

// The digest follows the list: the same inputs in the same order are the same
// list, and a shorter, reordered or differently split list is another one.
func TestInputsDigestFollowsTheInputList(t *testing.T) {
	digest := func(inputs ...string) string { return inputsDigest(&inputsProvider{inputs: inputs}) }

	require.Equal(t, digest("a", "b", "c"), digest("a", "b", "c"))
	require.NotEqual(t, digest("a", "b", "c"), digest("a", "b"))
	require.NotEqual(t, digest("a", "b", "c"), digest("c", "b", "a"))
	require.NotEqual(t, digest("a", "bc"), digest("ab", "c"), "field boundaries are part of the digest")
}

// A checkpoint records the list its positions were written for, so loading it
// against another list drops them instead of applying them to other targets.
func TestSavedCheckpointDropsProgressOfAnotherInputList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")

	saved := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	saved.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{1: {}}}
	runner := &Runner{resumeCfg: saved, resumeInputsDigest: inputsDigest(&inputsProvider{inputs: []string{"a", "b", "c"}})}
	require.NoError(t, runner.SaveResumeConfig(path))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "inputsDigest", "the checkpoint says which list its positions describe")

	// the same list keeps the progress
	loaded := types.NewResumeCfg()
	require.NoError(t, json.Unmarshal(data, &loaded))
	dropped, mismatch := loaded.ApplyInputsDigest(inputsDigest(&inputsProvider{inputs: []string{"a", "b", "c"}}))
	require.False(t, mismatch)
	require.Zero(t, dropped)
	require.Contains(t, loaded.ResumeFrom, "template")

	// another list of the same length drops it
	loaded = types.NewResumeCfg()
	require.NoError(t, json.Unmarshal(data, &loaded))
	dropped, mismatch = loaded.ApplyInputsDigest(inputsDigest(&inputsProvider{inputs: []string{"x", "y", "z"}}))
	require.True(t, mismatch)
	require.Equal(t, 1, dropped)
	require.Empty(t, loaded.ResumeFrom)
}

// A checkpoint written before the digest existed cannot be checked, so it keeps
// the meaning it had.
func TestSavedCheckpointWithoutADigestIsTrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{"template":{"completed":false,"inFlight":{"1":{}}}}}`), 0o644))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, strings.ToLower(string(data)), "inputsdigest")

	loaded := types.NewResumeCfg()
	require.NoError(t, json.Unmarshal(data, &loaded))
	dropped, mismatch := loaded.ApplyInputsDigest(inputsDigest(&inputsProvider{inputs: []string{"x", "y", "z"}}))
	require.False(t, mismatch)
	require.Zero(t, dropped)
	require.Contains(t, loaded.ResumeFrom, "template")
}

// The digest must describe the list the engine iterates, which is not the list
// New built: -uncover adds the hosts the templates ask for, and preflight
// replaces the provider with a filtered view. A checkpoint written for the list
// New built describes another list, so its positions cannot be applied.
func TestInputsDigestIsTakenAfterTheListChanges(t *testing.T) {
	base := &inputsProvider{inputs: []string{"a", "b", "c"}}

	loaded := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	loaded.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	loaded.SetInputsDigest(inputsDigest(base))

	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{inputProvider: base, resumeCfg: loaded}

	// -uncover adds the host a loaded template asked for
	base.inputs = append(base.inputs, "d")
	// preflight keeps only the targets that resolved and had the port
	allowed := mapsutil.NewSyncLockMap[string, struct{}]()
	for _, input := range []string{"a", "d"} {
		value := contextargs.NewMetaInput()
		value.Input = input
		key, err := value.MarshalString()
		require.NoError(t, err)
		_ = allowed.Set(key, struct{}{})
	}
	runner.inputProvider = &filteringInputProvider{base: base, allowed: allowed, allowCnt: 2}

	runner.applyInputsDigest()

	require.Equal(t, inputsDigest(runner.inputProvider), runner.savedInputsDigest(), "the digest describes the list the engine iterates")
	require.Empty(t, loaded.ResumeFrom, "positions of the list before the changes are dropped")
}

// A raw request is more than its URL: two inputs that share a URL but differ in
// method are different requests, so a list that swaps them is another list.
func TestInputsDigestIncludesTheRequestIdentity(t *testing.T) {
	withMethod := func(t *testing.T, method string) provider.InputProvider {
		t.Helper()

		target, err := urlutil.ParseURL("https://example.com/users", false)
		require.NoError(t, err)

		value := contextargs.NewMetaInput()
		value.Input = "https://example.com/users"
		//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
		value.ReqResp = &inputtypes.RequestResponse{
			URL:     *target,
			Request: &inputtypes.HttpRequest{Method: method},
		}

		return &metaInputProvider{values: []*contextargs.MetaInput{value}}
	}

	require.NotEqual(t, inputsDigest(withMethod(t, "GET")), inputsDigest(withMethod(t, "POST")))
	require.Equal(t, inputsDigest(withMethod(t, "GET")), inputsDigest(withMethod(t, "GET")))
}

// metaInputProvider is a fixed list of inputs, raw requests included.
type metaInputProvider struct {
	provider.InputProvider

	values []*contextargs.MetaInput
}

func (p *metaInputProvider) Count() int64 { return int64(len(p.values)) }
func (p *metaInputProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	for _, value := range p.values {
		if !callback(value) {
			return
		}
	}
}

// The digest is a full pass over the input list, so its cost per target is what
// a resumed scan pays before it starts.
func BenchmarkInputsDigest(b *testing.B) {
	inputs := make([]string, 0, 100000)
	for index := range 100000 {
		inputs = append(inputs, fmt.Sprintf("https://host-%d.example.com:443/api/v1/items", index))
	}
	target := &inputsProvider{inputs: inputs}

	b.ResetTimer()
	for range b.N {
		_ = inputsDigest(target)
	}
}
