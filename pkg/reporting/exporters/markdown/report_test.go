package markdown

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func makeEvent(id string) *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID: id,
		Host:       "https://example.com",
		Matched:    "https://example.com/admin",
		Type:       "http",
		Timestamp:  time.Now(),
		Info: model.Info{
			Name:           "Finding " + id,
			SeverityHolder: severity.Holder{Severity: severity.High},
		},
		Request:  "GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secret",
		Response: "HTTP/1.1 200 OK",
	}
}

// The reports hold raw requests and responses, so neither the directory nor a
// file in it may be readable by another user.
func TestTheReportsArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	directory := filepath.Join(t.TempDir(), "report")
	exporter, err := New(&Options{Directory: directory})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(makeEvent("one")))
	require.NoError(t, exporter.Close())

	info, err := os.Stat(directory)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the report directory is private")

	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		fileInfo, err := entry.Info()
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm(), entry.Name())
	}
}

// Creating the exporter must not touch the previous report: a scan that dies
// before it finds anything leaves what the last one wrote.
func TestCreatingTheExporterKeepsThePreviousIndex(t *testing.T) {
	directory := t.TempDir()
	index := filepath.Join(directory, indexFileName)
	require.NoError(t, os.WriteFile(index, []byte("the previous index\n"), 0o600))

	_, err := New(&Options{Directory: directory})
	require.NoError(t, err)

	data, err := os.ReadFile(index)
	require.NoError(t, err)
	require.Equal(t, "the previous index\n", string(data))
}

// Every finding adds one row, whichever goroutine wrote it.
func TestConcurrentFindingsEachGetOneIndexRow(t *testing.T) {
	const workers = 8
	directory := filepath.Join(t.TempDir(), "report")
	exporter, err := New(&Options{Directory: directory})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, exporter.Export(makeEvent(fmt.Sprintf("w%d", worker))))
		}()
	}
	wg.Wait()
	require.NoError(t, exporter.Close())

	data, err := os.ReadFile(filepath.Join(directory, indexFileName))
	require.NoError(t, err)
	rows := strings.Count(string(data), "\n| [")
	require.Equal(t, workers, rows, "each finding is one row of the index:\n%s", data)
}
