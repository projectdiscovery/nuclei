package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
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
