package pdcp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// newPipeUploadWriter returns an UploadWriter wired to a plain HTTP server that
// records every uploaded body, plus the write end of the results pipe.
func newPipeUploadWriter(t *testing.T, ctx context.Context) (*UploadWriter, *io.PipeWriter, func() int) {
	t.Helper()
	var (
		mu    sync.Mutex
		total int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		total += len(body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(srv.Close)
	parsed, err := url.Parse(srv.URL)
	require.NoError(t, err)

	u := &UploadWriter{
		creds:     &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL},
		uploadURL: parsed,
		client:    newUploadClient(),
		done:      make(chan struct{}, 1),
		TeamID:    NoneTeamID,
		Logger:    gologger.DefaultLogger,
	}
	reader, writer := io.Pipe()
	go u.autoCommit(ctx, reader)
	return u, writer, func() int {
		mu.Lock()
		defer mu.Unlock()
		return total
	}
}

// TestAutoCommitKeepsLineThatOverflowsChunk checks that the line which pushes the
// buffer past MaxChunkSize is uploaded with the next chunk instead of dropped.
func TestAutoCommitKeepsLineThatOverflowsChunk(t *testing.T) {
	u, w, uploaded := newPipeUploadWriter(t, context.Background())

	line := strings.Repeat("a", 1500*1024) + "\n"
	const lines = 8 // ~12 MB, three chunks
	for i := 0; i < lines; i++ {
		_, err := w.Write([]byte(line))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())

	select {
	case <-u.done:
	case <-time.After(30 * time.Second):
		t.Fatal("uploader did not finish")
	}
	require.Equal(t, lines*len(line), uploaded(), "every written result must be uploaded")
}

// TestAutoCommitDrainsBeforeDone checks that results still queued when the pipe
// is closed are uploaded before the uploader reports done.
func TestAutoCommitDrainsBeforeDone(t *testing.T) {
	u, w, uploaded := newPipeUploadWriter(t, context.Background())

	var written int
	for i := 0; i < 50; i++ {
		line := `{"template-id":"t","i":` + strings.Repeat("1", i%7+1) + "}\n"
		_, err := w.Write([]byte(line))
		require.NoError(t, err)
		written += len(line)
	}
	require.NoError(t, w.Close())
	<-u.done
	require.Equal(t, written, uploaded())
	require.Equal(t, int32(50), u.counter.Load())
}

// TestAutoCommitCancelDoesNotBlockWriters checks that cancelling the context
// does not leave writers of the results pipe blocked forever.
func TestAutoCommitCancelDoesNotBlockWriters(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	u, w, _ := newPipeUploadWriter(t, ctx)
	cancel()
	<-u.done

	var finished atomic.Bool
	go func() {
		for i := 0; i < 100; i++ {
			if _, err := w.Write([]byte("{}\n")); err != nil {
				break
			}
		}
		finished.Store(true)
	}()
	require.Eventually(t, finished.Load, 5*time.Second, 10*time.Millisecond, "writers blocked after the uploader stopped")
	_ = w.Close()
}

// TestSetScanIDConcurrentWithUpload runs under -race: the scan id is set by the
// caller while the uploader goroutine reads and assigns it.
func TestSetScanIDConcurrentWithUpload(t *testing.T) {
	u, w, _ := newPipeUploadWriter(t, context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = u.SetScanID("abcdefghij0123456789")
		}
	}()
	for i := 0; i < 50; i++ {
		_, _ = w.Write([]byte("{}\n"))
	}
	_ = w.Close()
	wg.Wait()
	<-u.done
}
