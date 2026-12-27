package engine

import (
	"context"
	"os"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestStartupCleanupRemovesProfileDir(t *testing.T) {
	profileDir, err := os.MkdirTemp(t.TempDir(), "nuclei-*")
	require.NoError(t, err)

	started := &startup{tempDir: profileDir}
	started.cleanup()

	_, statErr := os.Stat(profileDir)
	require.True(t, os.IsNotExist(statErr), "the profile directory must be removed")

	// A second call runs after the directory is gone: it must stay quiet
	// instead of reporting the missing directory.
	require.NotPanics(t, started.cleanup)
}

func TestStartupCleanupOnEmptyStartup(t *testing.T) {
	// The CDP path allocates none of the three fields, and it must not be
	// special-cased by every caller.
	require.NotPanics(t, (&startup{}).cleanup)
}

func TestNewWithContextRemovesProfileDirWhenProxyFails(t *testing.T) {
	// os.MkdirTemp("") places the profile directory in TMPDIR, so an empty
	// TMPDIR afterwards says the failed start left nothing behind.
	tempRoot := t.TempDir()
	// os.TempDir reads TMPDIR on Unix and TMP and TEMP on Windows, so a test that
	// set only TMPDIR would watch a directory the call never writes to there.
	t.Setenv("TMPDIR", tempRoot)
	t.Setenv("TMP", tempRoot)
	t.Setenv("TEMP", tempRoot)
	// GetTempPath2, which Go uses on Windows when it is available, prefers
	// SystemTemp for a service account.
	t.Setenv("SystemTemp", tempRoot)
	require.Equal(t, tempRoot, os.TempDir(), "the call must write its profile directory under the watched root")

	original := newHeadlessProxyFunc
	newHeadlessProxyFunc = func(*types.Options) (*headlessProxy, error) {
		return nil, errors.New("proxy listener failed")
	}
	t.Cleanup(func() { newHeadlessProxyFunc = original })

	// ShowBrowser keeps browserPath on the default browser, so the start fails
	// at the proxy instead of trying to download chrome-headless-shell.
	_, err := NewWithContext(context.Background(), &types.Options{ShowBrowser: true})
	require.Error(t, err)
	require.Contains(t, err.Error(), "proxy listener failed")

	entries, err := os.ReadDir(tempRoot)
	require.NoError(t, err)
	require.Empty(t, entries, "a failed proxy start must not leave the profile directory behind")
}
