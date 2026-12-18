package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

	inputs     []string
	iterations int
}

func (p *inputsProvider) Count() int64 { return int64(len(p.inputs)) }
func (p *inputsProvider) Close()       {}
func (p *inputsProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	p.iterations++
	for _, input := range p.inputs {
		value := contextargs.NewMetaInput()
		value.Input = input
		if !callback(value) {
			return
		}
	}
}

func requestDigest(t *testing.T, change func(*contextargs.MetaInput)) string {
	t.Helper()

	target, err := urlutil.ParseURL("https://example.com/users", false)
	require.NoError(t, err)

	value := contextargs.NewMetaInput()
	value.Input = "https://example.com/users"
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	value.ReqResp = &inputtypes.RequestResponse{
		URL:     *target,
		Request: &inputtypes.HttpRequest{Method: "GET"},
	}
	if change != nil {
		change(value)
	}

	return inputsDigest(&metaInputProvider{values: []*contextargs.MetaInput{value}})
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
	runner := &Runner{inputProvider: base, resumeCfg: loaded, resumeCfgLoaded: true}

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
	withMethod := func(method string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			value.ReqResp.Request.Method = method
		})
	}

	require.NotEqual(t, withMethod("GET"), withMethod("POST"))
	require.Equal(t, withMethod("GET"), withMethod("GET"))

	withURL := func(rawURL string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			parsed, err := urlutil.ParseURL(rawURL, false)
			require.NoError(t, err)
			value.ReqResp.URL = *parsed
		})
	}
	require.NotEqual(t, withURL("https://example.com/users"), withURL("https://example.com/admins"))

	withBody := func(body string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			value.ReqResp.Request.Body = body
		})
	}
	require.NotEqual(t, withBody("one"), withBody("two"))

	withRaw := func(raw string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			value.ReqResp.Request.Raw = raw
		})
	}
	require.NotEqual(t, withRaw("GET /users HTTP/1.1\r\n\r\n1"), withRaw("GET /users HTTP/1.1\r\n\r\n2"))

	withCustomIP := func(ip string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			value.CustomIP = ip
		})
	}
	require.NotEqual(t, withCustomIP("192.0.2.1"), withCustomIP("192.0.2.2"))
}

// Passive scans run a capture entry's response, and fuzzing uses its path
// params, so both are part of the target identity.
func TestInputsDigestIncludesResponseAndPathParams(t *testing.T) {
	withResponse := func(raw string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
			value.ReqResp.Response = &inputtypes.HttpResponse{Raw: raw}
		})
	}
	require.NotEqual(t,
		withResponse("HTTP/1.1 200 OK\r\n\r\none"),
		withResponse("HTTP/1.1 200 OK\r\n\r\ntwo"),
	)
	require.Equal(t,
		withResponse("HTTP/1.1 200 OK\r\n\r\none"),
		withResponse("HTTP/1.1 200 OK\r\n\r\none"),
	)

	withPathParams := func(params map[string]string) string {
		return requestDigest(t, func(value *contextargs.MetaInput) {
			value.ReqResp.PathParams = params
		})
	}
	first := withPathParams(map[string]string{"3": "book_title"})
	second := withPathParams(map[string]string{"3": "author"})
	require.NotEqual(t, first, second)

	same := map[string]string{"1": "tenant", "2": "user", "3": "book_title", "4": "chapter", "5": "page"}
	expected := withPathParams(same)
	for range 20 {
		require.Equal(t, expected, withPathParams(map[string]string{
			"1": "tenant", "2": "user", "3": "book_title", "4": "chapter", "5": "page",
		}))
	}
}

// An early interrupt keeps the loaded checkpoint's own digest until the final
// input list is applied, so its positions are never paired with a new list's
// digest.
func TestEarlySaveKeepsLoadedDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	loadedList := &inputsProvider{inputs: []string{"a", "b", "c"}}
	newList := &inputsProvider{inputs: []string{"x", "y", "z"}}

	loaded := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	loaded.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	loaded.SetInputsDigest(inputsDigest(loadedList))

	// the scan is interrupted before applyInputsDigest sees the new list
	runner := &Runner{resumeCfg: loaded, inputProvider: newList, resumeCfgLoaded: true}
	require.NoError(t, runner.SaveResumeConfig(path))

	next := types.NewResumeCfg()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &next))
	next.Compile()

	dropped, mismatch := next.ApplyInputsDigest(inputsDigest(newList))
	require.True(t, mismatch)
	require.Equal(t, 1, dropped)
	require.Empty(t, next.ResumeFrom)
}

// An early interrupt before preflight or uncover changes the list keeps a
// valid checkpoint's digest, so resuming the same list keeps its progress.
func TestEarlySaveKeepsCheckpointDigestBeforeFiltering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	filtered := &inputsProvider{inputs: []string{"a"}}
	unfiltered := &inputsProvider{inputs: []string{"a", "b"}}

	loaded := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	loaded.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	loaded.SetInputsDigest(inputsDigest(filtered))

	// the scan is interrupted before preflight replaces the provider
	runner := &Runner{resumeCfg: loaded, inputProvider: unfiltered, resumeCfgLoaded: true}
	require.NoError(t, runner.SaveResumeConfig(path))

	next := types.NewResumeCfg()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &next))
	next.Compile()

	dropped, mismatch := next.ApplyInputsDigest(inputsDigest(filtered))
	require.False(t, mismatch)
	require.Zero(t, dropped)
	require.Contains(t, next.ResumeFrom, "template")
}

// blockingInputsProvider holds Iterate open until released and records a
// close, so a test can tell whether another caller waited for the digest.
type blockingInputsProvider struct {
	provider.InputProvider

	inputs   []string
	started  chan struct{}
	release  chan struct{}
	setValue string
	closed   bool
}

func (p *blockingInputsProvider) Count() int64 { return int64(len(p.inputs)) }
func (p *blockingInputsProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	close(p.started)
	<-p.release
	for _, input := range p.inputs {
		if p.closed {
			break
		}
		value := contextargs.NewMetaInput()
		value.Input = input
		if !callback(value) {
			return
		}
	}
}
func (p *blockingInputsProvider) Close() { p.closed = true }
func (p *blockingInputsProvider) SetWithExclusions(_ string, value string) error {
	p.setValue = value
	return nil
}

type noopProgress struct{}

func (noopProgress) Stop()                           {}
func (noopProgress) Init(int64, int, int64)          {}
func (noopProgress) AddToTotal(int64)                {}
func (noopProgress) IncrementRequests()              {}
func (noopProgress) SetRequests(uint64)              {}
func (noopProgress) IncrementMatched()               {}
func (noopProgress) IncrementErrorsBy(int64)         {}
func (noopProgress) IncrementFailedRequestsBy(int64) {}

// An interrupt hashing the input list must not race with Close closing it.
func TestSavedInputsDigestDoesNotRaceWithClose(t *testing.T) {
	target := &blockingInputsProvider{inputs: []string{"a"}, started: make(chan struct{}), release: make(chan struct{})}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{inputProvider: target, options: types.DefaultOptions(), progress: noopProgress{}}

	digest := make(chan string, 1)
	go func() {
		digest <- runner.savedInputsDigest()
	}()

	<-target.started
	closed := make(chan struct{})
	go func() {
		runner.Close()
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("Close closed the input provider while its digest was still being taken")
	case <-time.After(25 * time.Millisecond):
	}

	close(target.release)
	require.Equal(t, inputsDigest(&inputsProvider{inputs: []string{"a"}}), <-digest)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after the digest was taken")
	}
}

// An interrupt hashing the input list must not race with preflight replacing
// the provider it hashes.
func TestSavedInputsDigestDoesNotRaceWithProviderSwap(t *testing.T) {
	target := &blockingInputsProvider{inputs: []string{"a"}, started: make(chan struct{}), release: make(chan struct{})}
	runner := &Runner{inputProvider: target}

	digest := make(chan string, 1)
	go func() {
		digest <- runner.savedInputsDigest()
	}()

	<-target.started
	swapped := make(chan struct{})
	go func() {
		runner.setInputProvider(&inputsProvider{inputs: []string{"b"}})
		close(swapped)
	}()

	select {
	case <-swapped:
		t.Fatal("the input provider was replaced while its digest was still being taken")
	case <-time.After(25 * time.Millisecond):
	}

	close(target.release)
	require.Equal(t, inputsDigest(&inputsProvider{inputs: []string{"a"}}), <-digest)
	<-swapped
	require.Equal(t, []string{"b"}, runner.inputProvider.(*inputsProvider).inputs)
}

// An interrupt hashing the input list must not race with -uncover adding a
// host to the provider.
func TestSavedInputsDigestWaitsForUncoveredInput(t *testing.T) {
	target := &blockingInputsProvider{
		inputs:  []string{"a"},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	runner := &Runner{inputProvider: target}

	digest := make(chan string, 1)
	go func() {
		digest <- runner.savedInputsDigest()
	}()

	<-target.started
	added := make(chan struct{})
	go func() {
		runner.setInputWithExclusions("exec", "b")
		close(added)
	}()

	select {
	case <-added:
		close(target.release)
		<-digest
		t.Fatal("the input provider was changed while its digest was still being taken")
	case <-time.After(25 * time.Millisecond):
	}

	close(target.release)
	require.Equal(t, inputsDigest(&inputsProvider{inputs: []string{"a"}}), <-digest)
	<-added
	require.Equal(t, "b", target.setValue)
}

// A fresh scan that saved a checkpoint before Close records the digest of the
// list its positions index.
func TestFreshScanSaveBeforeCloseKeepsDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	inputs := []string{"a", "b"}

	resumeCfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	resumeCfg.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{
		inputProvider: &inputsProvider{inputs: inputs},
		resumeCfg:     resumeCfg,
		options:       types.DefaultOptions(),
		progress:      noopProgress{},
	}

	require.NoError(t, runner.SaveResumeConfig(path))
	runner.Close()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), inputsDigest(&inputsProvider{inputs: inputs}))
}

// A fresh scan closed before the interrupt saves its checkpoint still records
// the digest of the list its positions index.
func TestFreshScanSaveAfterCloseKeepsDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	inputs := []string{"a", "b"}

	resumeCfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	resumeCfg.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{
		inputProvider: &inputsProvider{inputs: inputs},
		resumeCfg:     resumeCfg,
		options:       types.DefaultOptions(),
		progress:      noopProgress{},
	}

	runner.Close()
	require.NoError(t, runner.SaveResumeConfig(path))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), inputsDigest(&inputsProvider{inputs: inputs}))
}

// A fresh scan with a target in flight is progress worth keeping, so Close
// records the digest before the provider is closed.
func TestFreshScanCloseDigestsInFlightCurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	inputs := []string{"a", "b"}

	resumeCfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	resumeCfg.Current["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{
		inputProvider: &inputsProvider{inputs: inputs},
		resumeCfg:     resumeCfg,
		options:       types.DefaultOptions(),
		progress:      noopProgress{},
	}

	runner.Close()
	require.NoError(t, runner.SaveResumeConfig(path))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), inputsDigest(&inputsProvider{inputs: inputs}))
}

// Close of a fresh scan that saved no checkpoint does not pay for another walk
// of the input list.
func TestFreshScanCloseDoesNotDigestInputs(t *testing.T) {
	target := &inputsProvider{inputs: []string{"a", "b"}}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{
		inputProvider: target,
		resumeCfg:     types.NewResumeCfg(),
		options:       types.DefaultOptions(),
		progress:      noopProgress{},
	}

	runner.Close()
	require.Zero(t, target.iterations, "Close walks the input list only when a checkpoint took its digest")
}

// A scan that finished every template has no progress to save, so Close skips
// the input list walk.
func TestFreshScanCloseSkipsDigestForFinishedTemplates(t *testing.T) {
	target := &inputsProvider{inputs: []string{"a", "b"}}
	resumeCfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	resumeCfg.ResumeFrom["template"] = &types.ResumeInfo{}
	//nolint:exhaustruct,exhaustruct_v5 // the scan finished this template
	resumeCfg.Current["template"] = &types.ResumeInfo{Completed: true, InFlight: map[uint32]struct{}{}}
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{
		inputProvider: target,
		resumeCfg:     resumeCfg,
		options:       types.DefaultOptions(),
		progress:      noopProgress{},
	}

	runner.Close()
	require.Zero(t, target.iterations, "Close skips a finished scan that saved no checkpoint")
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

// A checkpoint deleted or renamed after New loaded it must still be compared
// against the final list: its positions are compiled, so skipping the check
// applies them to a list they do not describe.
func TestDigestComparedWhenCheckpointFileDisappears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	loadedList := &inputsProvider{inputs: []string{"a", "b", "c"}}
	newList := &inputsProvider{inputs: []string{"x", "y", "z"}}

	loaded := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	loaded.ResumeFrom["template"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	loaded.SetInputsDigest(inputsDigest(loadedList))
	loaded.Compile()

	// the file was there when New loaded it, and is gone once the list is final
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	options := &types.Options{Resume: path}
	require.True(t, options.ShouldLoadResume())
	require.NoError(t, os.Remove(path))
	require.False(t, options.ShouldLoadResume())

	runner := &Runner{options: options, resumeCfg: loaded, inputProvider: newList, resumeCfgLoaded: true}
	runner.applyInputsDigest()

	require.Empty(t, loaded.ResumeFrom, "the saved positions index a list this run does not iterate")
}

// A save that runs before the list is final, as the hang monitor's does during
// preflight, caches a digest of the unfiltered list. Preflight then replaces the
// provider, and a later save must write the digest of the list the engine
// iterates, not the one cached before it.
func TestFreshScanSaveBeforePreflightDoesNotKeepTheOldDigest(t *testing.T) {
	base := &inputsProvider{inputs: []string{"a", "b", "c"}}

	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	runner := &Runner{inputProvider: base, resumeCfg: types.NewResumeCfg()}

	early := runner.savedInputsDigest()
	require.Equal(t, inputsDigest(base), early, "the early save describes the list as it was")

	// preflight keeps only the targets that resolved and had the port
	allowed := mapsutil.NewSyncLockMap[string, struct{}]()
	for _, input := range []string{"b", "c"} {
		value := contextargs.NewMetaInput()
		value.Input = input
		key, err := value.MarshalString()
		require.NoError(t, err)
		_ = allowed.Set(key, struct{}{})
	}
	runner.inputProvider = &filteringInputProvider{base: base, allowed: allowed, allowCnt: 2}

	runner.applyInputsDigest()

	require.Equal(t, inputsDigest(runner.inputProvider), runner.savedInputsDigest(),
		"the checkpoint describes the list the engine iterates, not the one saved before preflight")
	require.NotEqual(t, early, runner.savedInputsDigest())
}
