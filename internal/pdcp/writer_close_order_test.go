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

// nopWriteCloser is a writer the test owns: Close does nothing to it.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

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

// A scan that ends straight after Close must still print the uploader's final
// line: Close waits for the uploader to finish, and the line is written before
// the uploader is reported as done.
func TestCloseWaitsForTheUploadersFinalLine(t *testing.T) {
	writer := &blockingWriter{release: make(chan struct{})}
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(writer)
	logger.SetMaxLevel(levels.LevelInfo)

	// A writer this test owns: the default one is the test binary's stdout, and
	// Close closes what it was given.
	standard, err := output.NewWriter(output.WithWriter(nopWriteCloser{io.Discard}))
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
	// A scan id means the uploader reports the scan when it finishes, which is
	// the line Close has to wait for.
	u.scanID = "abcdefghij0123456789"
	reader, pipeWriter := io.Pipe()
	go u.autoCommit(context.Background(), reader)
	require.NoError(t, pipeWriter.Close())

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		u.Close()
	}()

	select {
	case <-closed:
		close(writer.release)
		t.Fatalf("Close returned before the uploader's final line was written: %q", writer.String())
	case <-time.After(500 * time.Millisecond):
		// Close is waiting for the uploader, which is waiting for the log line.
	}

	close(writer.release)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the final line was written")
	}
	require.Contains(t, writer.String(), "Scan results uploaded to cloud")
}
