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

// A slow cloud upload must not stop the scan. The uploader used to read the
// results pipe and upload on one goroutine, so while an upload was in flight
// the four-line channel and then the pipe filled and every executor writing a
// result waited for the network. Records now queue while the upload is in
// flight, and a record beyond the queue is dropped and counted.
func TestAutoCommitDoesNotBlockWriterOnSlowUpload(t *testing.T) {
	var (
		release     = make(chan struct{})
		releaseOnce sync.Once
		uploads     atomic.Int32
	)
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// Deferred calls run in reverse order: register the server first so the
	// handler is released before Close waits for it, including on failure.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		<-release
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	defer srv.Close()
	defer unblock()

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
	go u.autoCommit(context.Background(), reader)

	// Enough records to fill the chunk the uploader builds (4 MB) and then the
	// queue behind it, so the drop is forced and not a matter of scheduling.
	record := []byte(strings.Repeat("x", 1023) + "\n")
	records := 3 * maxQueuedRecords

	written := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(written)
		for i := 0; i < records; i++ {
			if _, err := writer.Write(record); err != nil {
				return
			}
		}
	}()

	select {
	case <-written:
	case <-time.After(10 * time.Second):
		// Closing the pipe lets the reader and the uploader finish, so the
		// failure is this assertion and not a hung test binary.
		_ = writer.Close()
		t.Fatalf("writing %d results blocked while an upload was in flight", records)
	}
	accepted := time.Since(started)

	require.Greater(t, u.dropped.Load(), int64(0), "records past the queue are counted, not buffered without bound")
	require.Less(t, u.queuedBytes.Load(), int64(maxQueuedBytes), "the queue is bounded by bytes as well as records")
	t.Logf("accepted %d records in %s with one upload in flight, dropped %d", records, accepted, u.dropped.Load())

	unblock()
	require.NoError(t, writer.Close())
	select {
	case <-u.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the upload writer did not finish after the pipe closed")
	}
	require.Greater(t, uploads.Load(), int32(0), "the queued records were uploaded once the server answered")
}
