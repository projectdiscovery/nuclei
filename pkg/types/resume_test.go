package types

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/stretchr/testify/require"
)

func TestGeneratedResumePathsUseStateDirectory(t *testing.T) {
	stateDir := t.TempDir()
	oldStateDir := config.DefaultConfig.GetStateDir()
	config.DefaultConfig.SetStateDir(stateDir)
	t.Cleanup(func() { config.DefaultConfig.SetStateDir(oldStateDir) })

	resumePath := DefaultResumeFilePath()
	if filepath.Dir(resumePath) != stateDir || !strings.HasPrefix(filepath.Base(resumePath), "resume-") {
		t.Fatalf("resume path = %q, want generated file under %q", resumePath, stateDir)
	}
	if got, want := DefaultCrashResumeFilePath("dump"), filepath.Join(stateDir, "crash-resume-file-dump.dump"); got != want {
		t.Fatalf("crash resume path = %q, want %q", got, want)
	}
}

// A template saved with nothing in flight has no position to resume from, so
// Compile must not skip any target of it.
func TestCompileWithNothingInFlight(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		inFlight map[uint32]struct{}
		want     uint32
	}{
		{name: "nil", inFlight: nil, want: 0},
		{name: "empty", inFlight: map[uint32]struct{}{}, want: 0},
		{name: "in flight", inFlight: map[uint32]struct{}{3: {}, 5: {}}, want: 3},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := NewResumeCfg()
			//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
			cfg.ResumeFrom["probe"] = &ResumeInfo{InFlight: test.inFlight}
			cfg.Compile()

			if got := cfg.ResumeFrom["probe"].GetSkipUnder(); got != test.want {
				t.Fatalf("SkipUnder = %d, want %d", got, test.want)
			}
		})
	}
}

// savedState is the progress of one template, as a test writes it.
type savedState struct {
	completed bool
	inFlight  []uint32
}

func (state *savedState) info() *ResumeInfo {
	inFlight := make(map[uint32]struct{}, len(state.inFlight))
	for _, position := range state.inFlight {
		inFlight[position] = struct{}{}
	}

	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	return &ResumeInfo{Completed: state.completed, InFlight: inFlight}
}

// A saved scan must keep the progress it loaded for the templates it didn't
// start, and for the ones it started without finishing a target. It reports
// what it did for a template with a target in flight or a completed template.
func TestSnapshot(t *testing.T) {
	t.Parallel()

	var (
		done      = &savedState{completed: true, inFlight: nil}
		idle      = &savedState{completed: false, inFlight: nil}
		inFlight2 = &savedState{completed: false, inFlight: []uint32{2}}
		inFlight3 = &savedState{completed: false, inFlight: []uint32{3}}
	)

	tests := []struct {
		name    string
		loaded  *savedState
		current *savedState
		want    *savedState
	}{
		{name: "only loaded", loaded: inFlight2, current: nil, want: inFlight2},
		{name: "only loaded and completed", loaded: done, current: nil, want: done},
		{name: "only current", loaded: nil, current: inFlight3, want: inFlight3},
		{name: "loaded completed, current idle", loaded: done, current: idle, want: done},
		{name: "loaded in flight, current idle", loaded: inFlight2, current: idle, want: inFlight2},
		{name: "loaded in flight, current in flight", loaded: inFlight2, current: inFlight3, want: inFlight3},
		{name: "loaded in flight, current completed", loaded: inFlight2, current: done, want: done},
		{name: "loaded completed, current completed", loaded: done, current: done, want: done},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := NewResumeCfg()
			if test.loaded != nil {
				cfg.ResumeFrom["probe"] = test.loaded.info()
			}

			if test.current != nil {
				cfg.Current["probe"] = test.current.info()
			}

			cfg.Compile()

			saved := cfg.Snapshot().ResumeFrom
			if len(saved) != 1 || saved["probe"] == nil {
				t.Fatalf("saved templates = %v, want only probe", saved)
			}

			info := saved["probe"]
			if info.Completed != test.want.completed {
				t.Errorf("completed = %t, want %t", info.Completed, test.want.completed)
			}

			if inFlight := slices.Sorted(maps.Keys(info.InFlight)); !slices.Equal(inFlight, test.want.inFlight) {
				t.Errorf("in flight = %v, want %v", inFlight, test.want.inFlight)
			}
		})
	}
}

// Saving must not change the progress that the running scan still uses.
func TestSnapshotLeavesProgressUntouched(t *testing.T) {
	t.Parallel()

	cfg := NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom["unreached"] = &ResumeInfo{InFlight: map[uint32]struct{}{4: {}}}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.Current["reached"] = &ResumeInfo{}
	cfg.Compile()

	snapshot := cfg.Snapshot()
	if snapshot.ResumeFrom["unreached"] == nil || snapshot.ResumeFrom["reached"] == nil {
		t.Fatalf("saved progress = %v, want unreached and reached", snapshot.ResumeFrom)
	}

	snapshot.ResumeFrom["unreached"].InFlight[9] = struct{}{}
	snapshot.ResumeFrom["reached"].Completed = true

	if len(cfg.Current) != 1 || cfg.Current["reached"].Completed {
		t.Fatalf("Current changed: %v", cfg.Current)
	}

	if _, ok := cfg.ResumeFrom["unreached"].InFlight[9]; ok || len(cfg.ResumeFrom) != 1 {
		t.Fatalf("ResumeFrom changed: %v", cfg.ResumeFrom)
	}
}

// The digest of the input list travels with the checkpoint, so a resumed scan
// can tell whether the saved positions describe its own list.
func TestResumeCfgInputsDigest(t *testing.T) {
	t.Parallel()

	cfg := NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom["probe"] = &ResumeInfo{}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.Current["probe"] = &ResumeInfo{}
	cfg.SetInputsDigest("abc")

	require.Equal(t, "abc", cfg.InputsDigest)

	// written before the field existed: it carries no digest, so it cannot be
	// checked and is trusted
	require.Empty(t, NewResumeCfg().InputsDigest)

	// the digest is saved and loaded with the rest of the checkpoint
	data, err := json.Marshal(cfg.Snapshot())
	require.NoError(t, err)

	var loaded ResumeCfg
	require.NoError(t, json.Unmarshal(data, &loaded))
	require.Equal(t, "abc", loaded.InputsDigest)

	// another list drops the saved positions, reports the work that is repeated,
	// and leaves this scan's own progress alone
	dropped, mismatch := cfg.ApplyInputsDigest("def")
	require.True(t, mismatch)
	require.Equal(t, 1, dropped)
	require.Empty(t, cfg.ResumeFrom)
	require.NotEmpty(t, cfg.Current)
}

// Applying the digest of the list this run iterates keeps the saved positions
// only when they were written for that list.
func TestResumeCfgApplyInputsDigest(t *testing.T) {
	t.Parallel()

	cfg := NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom["a"] = &ResumeInfo{}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom["b"] = &ResumeInfo{}

	// a checkpoint written before the field existed is trusted, and gains the
	// digest of this run
	dropped, mismatch := cfg.ApplyInputsDigest("list-1")
	require.False(t, mismatch)
	require.Zero(t, dropped)
	require.Len(t, cfg.ResumeFrom, 2)

	// the same list keeps them
	dropped, mismatch = cfg.ApplyInputsDigest("list-1")
	require.False(t, mismatch)
	require.Zero(t, dropped)
	require.Len(t, cfg.ResumeFrom, 2)

	// another list drops them, and says how many templates lost progress
	dropped, mismatch = cfg.ApplyInputsDigest("list-2")
	require.True(t, mismatch)
	require.Equal(t, 2, dropped)
	require.Empty(t, cfg.ResumeFrom)
	require.Equal(t, "list-2", cfg.InputsDigest)
}

// A result that could not be written reopens its target, and the completion the
// loop reaches afterwards must not hide it: a completed entry with a target in
// flight is what Compile empties, and the resume then skips the finding.
func TestReopenedTargetSurvivesTheCompletionThatFollows(t *testing.T) {
	info := &ResumeInfo{}
	info.InitInFlight()

	info.ReopenTarget(4)
	info.MarkCompleted()

	require.False(t, info.IsCompleted(), "the entry is not complete once it lost a result")
	require.True(t, info.IsInFlight(4), "the target stays in flight")

	info.MarkCompleted()
	require.False(t, info.IsCompleted(), "a later completion is refused as well")
}

// The other order is the usual one: the loop finished, the entry is complete,
// and the interaction result arrives from the poll loop afterwards.
func TestReopenClearsACompletionAlreadyReached(t *testing.T) {
	info := &ResumeInfo{}
	info.InitInFlight()

	info.MarkCompleted()
	info.ReopenTarget(4)

	require.False(t, info.IsCompleted(), "the entry goes back to unfinished")
	require.True(t, info.IsInFlight(4), "the target is in flight again")
}
