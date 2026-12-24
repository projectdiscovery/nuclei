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

// A slow cloud upload must slow the scan, not lose results. The queue is
// bounded by records and by bytes, and a record that does not fit waits for the
// uploader: the writer blocks while an upload is in flight, and every record
// reaches the server once the upload finishes.
func TestAutoCommitWaitsOnAFullQueueInsteadOfDropping(t *testing.T) {
	var (
		release     = make(chan struct{})
		releaseOnce sync.Once
		received    atomic.Int64
		uploads     atomic.Int32
	)
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// Deferred calls run in reverse order: register the server first so the
	// handler is released before Close waits for it, including on failure.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		uploads.Add(1)
		<-release
		received.Add(int64(len(body)))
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

	// More records than the chunk the uploader builds (4 MB) plus the queue
	// behind it, so the writer has to wait and not merely schedule badly.
	record := []byte(strings.Repeat("x", 1023) + "\n")
	records := 3 * maxQueuedRecords

	written := make(chan struct{})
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
		_ = writer.Close()
		t.Fatalf("writing %d results finished while one upload was still in flight: the queue must wait for the uploader", records)
	case <-time.After(500 * time.Millisecond):
	}

	unblock()
	select {
	case <-written:
	case <-time.After(10 * time.Second):
		_ = writer.Close()
		t.Fatalf("writing %d results did not finish after the upload was released", records)
	}
	require.NoError(t, writer.Close())
	select {
	case <-u.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the upload writer did not finish after the pipe closed")
	}
	require.Greater(t, uploads.Load(), int32(0), "the queued records were uploaded once the server answered")
	require.Equal(t, int64(len(record))*int64(records), received.Load(), "every record the scan wrote reaches the server")
}
