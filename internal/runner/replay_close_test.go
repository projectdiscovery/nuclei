package runner

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/replay"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// The replay corpus is finished on the exit path the signal handler takes, not
// only in RunEnumeration's defer: with Replace mode the events sit in a temp
// file until the corpus is committed, so a scan stopped with SIGINT would leave
// no corpus at all.
func TestCloseCommitsTheReplayCorpus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corpus.jsonl")
	recorder, err := replay.NewRecorder(path, nil)
	require.NoError(t, err)

	runner := &Runner{options: &types.Options{}, Logger: &gologger.Logger{}}
	runner.setRecorder(recorder)

	require.NoFileExists(t, path, "Replace mode keeps the corpus in a temp file until it is committed")
	require.NoError(t, runner.Close())
	require.FileExists(t, path, "the corpus is committed on the exit path that skips RunEnumeration's defers")

	// the other exit path finishes nothing twice
	require.NoError(t, runner.closeRecorder())
}

// A shutdown that reaches Close while the scan is still loading has no recorder
// to finish, and it must not spend the close the recorder needs once the scan
// attaches one: the corpus would stay in Replace mode's temp file.
func TestCloseBeforeARecorderIsAttachedKeepsTheClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corpus.jsonl")
	runner := &Runner{options: &types.Options{}, Logger: &gologger.Logger{}}
	require.NoError(t, runner.Close())

	recorder, err := replay.NewRecorder(path, nil)
	require.NoError(t, err)
	runner.setRecorder(recorder)

	require.NoError(t, runner.closeRecorder())
	require.FileExists(t, path, "the corpus is committed when a recorder is attached after the first close")
	// the exit path that follows finishes nothing twice
	require.NoError(t, runner.closeRecorder())
}
