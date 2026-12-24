package pdcp

import (
	"bytes"
	"context"
	"fmt"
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
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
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

// TestAutoCommitDoesNotGrowChunkAfterFailedUpload checks that a chunk whose
// upload failed is not extended past MaxChunkSize with the next lines.
func TestAutoCommitDoesNotGrowChunkAfterFailedUpload(t *testing.T) {
	var (
		mu      sync.Mutex
		sizes   []int
		reqSeen int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqSeen++
		first := reqSeen == 1
		sizes = append(sizes, len(body))
		mu.Unlock()
		if first {
			// a 4xx is not retried by the client, the upload fails at once
			w.WriteHeader(http.StatusBadRequest)
			return
		}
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
	reader, w := io.Pipe()
	go u.autoCommit(context.Background(), reader)

	line := strings.Repeat("a", 1500*1024) + "\n"
	for i := 0; i < 6; i++ {
		_, err := w.Write([]byte(line))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	<-u.done

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, sizes)
	for _, size := range sizes {
		require.LessOrEqual(t, size, MaxChunkSize, "a chunk must never exceed MaxChunkSize")
	}
}

// TestSummaryCountsOnlyAcceptedUploads covers the end of an upload whose last
// chunk the server refused. The summary used to report every record the writer
// had read from the pipe, so a refused last chunk still read as a complete
// upload. Only the records of an accepted chunk count, and a failed final flush
// is reported as a failure.
func TestSummaryCountsOnlyAcceptedUploads(t *testing.T) {
	var (
		mu       sync.Mutex
		reqSeen  int
		accepted int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqSeen++
		first := reqSeen == 1
		if first {
			accepted += bytes.Count(body, []byte("\n"))
		}
		mu.Unlock()
		if first {
			_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
			return
		}
		// the last chunk is refused; a 4xx is not retried by the client
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)

	logs := &recordingLogWriter{}
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(logs)
	logger.SetMaxLevel(levels.LevelInfo)

	parsed, err := url.Parse(srv.URL)
	require.NoError(t, err)
	u := &UploadWriter{
		creds:     &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL},
		uploadURL: parsed,
		client:    newUploadClient(),
		done:      make(chan struct{}, 1),
		TeamID:    NoneTeamID,
		Logger:    logger,
	}
	u.scanID = "abcdefghij0123456789"
	reader, w := io.Pipe()
	go u.autoCommit(context.Background(), reader)

	// Two 1.5 MB records fill a chunk; the third waits for the next one, which
	// the server refuses at close.
	line := strings.Repeat("a", 1500*1024) + "\n"
	for i := 0; i < 3; i++ {
		_, err := w.Write([]byte(line))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	<-u.done

	mu.Lock()
	got := accepted
	mu.Unlock()
	require.Equal(t, 2, got, "the first chunk carries two records")
	require.Equal(t, int32(got), u.counter.Load(),
		"the counter counts the records the server accepted, not the ones read")

	out := logs.String()
	require.Contains(t, out, "Failed to upload the last chunk of scan results to cloud")
	require.Contains(t, out, "2 records were uploaded")
	require.NotContains(t, out, "Scan results uploaded to cloud, you can view scan results at",
		"a refused final chunk must not be reported as a complete upload")
}

// recordingLogWriter keeps the log lines a test logger writes.
type recordingLogWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *recordingLogWriter) Write(p []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, _ = w.buf.Write(p)
}

func (w *recordingLogWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// TestCloseUploadsResultsWrittenBeforeClose runs the real writer: results
// written before Close must reach the server, which they did not when Close
// cancelled the uploader before closing the output pipe.
func TestCloseUploadsResultsWrittenBeforeClose(t *testing.T) {
	var (
		mu    sync.Mutex
		lines int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// a slow server keeps the uploader busy, so results pile up behind it
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		lines += bytes.Count(body, []byte("\n"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(srv.Close)

	u, err := NewUploadWriter(context.Background(), gologger.DefaultLogger, &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL})
	require.NoError(t, err)

	const results = 12
	big := strings.Repeat("a", 1500*1024)
	for i := 0; i < results; i++ {
		require.NoError(t, u.Write(&output.ResultEvent{TemplateID: "close-test", Host: "example.com", Matched: fmt.Sprintf("https://example.com/%d/%s", i, big)}))
	}

	closed := make(chan struct{})
	go func() {
		u.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return")
	}

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, results, lines, "Close must upload every result written before it")
}

// TestSettersConcurrentWithUpload runs under -race: the scan name and team id
// are set by the caller while the uploader goroutine reads them to build
// requests, and the request carries the values that were set.
func TestSettersConcurrentWithUpload(t *testing.T) {
	var (
		mu       sync.Mutex
		lastTeam string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		lastTeam = r.Header.Get(teamIDHeader)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(srv.Close)
	u, err := NewUploadWriter(context.Background(), gologger.DefaultLogger, &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL})
	require.NoError(t, err)

	// Set the expected team before any upload can start, so the final check
	// does not depend on the setter goroutine having run once.
	u.SetTeamID("team-1")

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				u.SetScanName("scan")
				u.SetTeamID("team-1")
			}
		}
	}()
	// large results overflow the chunk, so uploads run while the setters do
	big := strings.Repeat("a", 1500*1024)
	for i := 0; i < 8; i++ {
		_ = u.Write(&output.ResultEvent{TemplateID: "t", Host: "h", Matched: big})
	}
	u.Close()
	close(stop)
	<-done

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "team-1", lastTeam)
}

// TestCloseTwiceAndAfterCancel checks that Close can be called more than once
// and after the parent context is gone, without blocking.
func TestCloseTwiceAndAfterCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	u, err := NewUploadWriter(ctx, gologger.DefaultLogger, &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL})
	require.NoError(t, err)
	require.NoError(t, u.Write(&output.ResultEvent{TemplateID: "t", Host: "h"}))
	cancel()

	closed := make(chan struct{})
	go func() {
		u.Close()
		u.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(15 * time.Second):
		t.Fatal("Close blocked")
	}
}
