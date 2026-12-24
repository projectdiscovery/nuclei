package runner

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// resumeRunner returns a runner whose resume checkpoint marks the given template
// as completed.
func resumeRunner(t *testing.T, templateID string) *Runner {
	t.Helper()

	// the checkpoint holds the merged view in ResumeFrom, which is what the file
	// carries: Current is the running state and is not serialized
	resumeCfg := types.NewResumeCfg()
	resumeCfg.ResumeFrom[templateID] = &types.ResumeInfo{Completed: true}

	return &Runner{resumeCfg: resumeCfg}
}

// loadResumeFile reads a resume file the way the loader does, so a test fails on
// a file that cannot be parsed rather than only on its bytes.
func loadResumeFile(t *testing.T, path string) *types.ResumeCfg {
	t.Helper()

	loaded := types.NewResumeCfg()
	require.NoError(t, json.Unmarshal(mustRead(t, path), loaded), "the resume file must stay parseable")

	return loaded
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	return data
}

// A scan killed while the checkpoint is written leaves the previous checkpoint
// intact: the new one goes to a temp file and only the rename publishes it.
// Writing the destination directly, as the checkpoint used to, leaves half a
// document behind, which is the contrast below.
//
//nolint:paralleltest // the test writes files in its own temp dir
func TestSaveResumeConfigKeepsPreviousFileWhenKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")

	require.NoError(t, resumeRunner(t, "first").SaveResumeConfig(path))
	require.True(t, loadResumeFile(t, path).ResumeFrom["first"].Completed)

	// what a kill during a direct write leaves: a document that cannot be read
	direct := filepath.Join(t.TempDir(), "direct.cfg")
	require.NoError(t, os.WriteFile(direct, []byte(`{"resumeFrom":{"second":{"compl`), 0o600))
	require.Error(t, json.Unmarshal(mustRead(t, direct), types.NewResumeCfg()))

	// the write a kill interrupts now: half a document in the temp file, and no
	// commit ever runs
	interrupted, err := sink.Open(sink.Options{Path: path, Mode: sink.Replace})
	require.NoError(t, err)
	require.NoError(t, interrupted.Write([]byte(`{"resumeFrom":{"second":{"compl`)))
	// A killed process releases its file handle without publishing the file.
	require.NoError(t, interrupted.Release())

	require.True(t, loadResumeFile(t, path).ResumeFrom["first"].Completed,
		"the checkpoint of the previous run must still be readable")

	// the next run saves over it
	require.NoError(t, resumeRunner(t, "third").SaveResumeConfig(path))
	require.True(t, loadResumeFile(t, path).ResumeFrom["third"].Completed)
}

// A checkpoint that cannot be written is reported, with the file named, instead
// of being dropped: the caller logs it at exit and the scan's progress is known
// to be lost rather than silently lost.
//
//nolint:paralleltest // the test writes files in its own temp dir
func TestSaveResumeConfigReportsUnwritableDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "closed")
	// A regular file cannot hold a checkpoint on any OS or under elevated rights.
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))

	path := filepath.Join(dir, "resume.cfg")

	err := resumeRunner(t, "first").SaveResumeConfig(path)
	require.Error(t, err, "an unwritable directory must be reported")
	// the checkpoint's directory is created first, so a destination that cannot
	// hold it is reported with the directory that could not be created
	require.ErrorContains(t, err, strconv.Quote(dir), "the error names the path that was not written")
	require.NoFileExists(t, path)
}

// The checkpoint is the same document it was before: same bytes, same 0600 file
// in a 0700 directory, so a resume file written before the change still loads.
//
//nolint:paralleltest // the test writes files in its own temp dir
func TestSaveResumeConfigKeepsFormatAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "resume.cfg")
	runner := resumeRunner(t, "first")

	require.NoError(t, runner.SaveResumeConfig(path))

	before, err := json.MarshalIndent(runner.resumeCfg.Snapshot(), "", "\t")
	require.NoError(t, err)
	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, written, "the file keeps the bytes the previous writer produced")

	fileInfo, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	require.True(t, dirInfo.IsDir())
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	}

	require.True(t, loadResumeFile(t, path).ResumeFrom["first"].Completed)
}
