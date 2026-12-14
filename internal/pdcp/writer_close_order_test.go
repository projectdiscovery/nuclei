package pdcp

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// blockingWriter holds the first line it is given until the test releases it,
// so the test can tell whether Close waited for the log line or not.
type blockingWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte, _ levels.Level) {
	w.once.Do(func() { <-w.release })
	w.mu.Lock()
	defer w.mu.Unlock()
	_, _ = w.buf.Write(p)
}

func (w *blockingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// A scan that drops cloud results and ends straight after Close must still
// print the warning: Close waits for the uploader to finish, and the warning is
// written before the uploader is reported as done.
func TestCloseWaitsForTheDroppedResultsWarning(t *testing.T) {
	writer := &blockingWriter{release: make(chan struct{})}
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(writer)
	logger.SetMaxLevel(levels.LevelWarning)

	standard, err := output.NewWriter()
	require.NoError(t, err)

	parsed, err := url.Parse("http://127.0.0.1:1")
	require.NoError(t, err)
	u := &UploadWriter{
		StandardWriter: standard,
		creds:          &pdcpauth.PDCPCredentials{APIKey: "k", Server: "http://127.0.0.1:1"},
		uploadURL:      parsed,
		client:         newUploadClient(),
		done:           make(chan struct{}, 1),
		TeamID:         NoneTeamID,
		Logger:         logger,
		cancel:         func() {},
	}
	reader, pipeWriter := io.Pipe()
	go u.autoCommit(context.Background(), reader)
	// A result the queue could not keep: the line Close has to report.
	u.dropped.Add(1)
	require.NoError(t, pipeWriter.Close())

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		u.Close()
	}()

	select {
	case <-closed:
		close(writer.release)
		t.Fatalf("Close returned before the dropped results warning was written: %q", writer.String())
	case <-time.After(500 * time.Millisecond):
		// Close is waiting for the uploader, which is waiting for the log line.
	}

	close(writer.release)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the warning was written")
	}
	require.Contains(t, writer.String(), "Dropped 1 scan result(s)")
}
