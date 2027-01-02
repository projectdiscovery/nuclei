package pdcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// newStatusUploadWriter returns a writer for a server that answers the nth
// upload, counted from 1, with status(n).
func newStatusUploadWriter(t *testing.T, ctx context.Context, status func(n int32) int) (*UploadWriter, *bytes.Buffer) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status(requests.Add(1)))
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(srv.Close)

	logs := &bytes.Buffer{}
	logger := &gologger.Logger{}
	logger.SetMaxLevel(levels.LevelVerbose)
	logger.SetFormatter(formatter.NewCLI(true))
	logger.SetWriter(&utils.CaptureWriter{Buffer: logs})
	u, err := NewUploadWriter(ctx, logger, &pdcpauth.PDCPCredentials{APIKey: "k", Server: srv.URL})
	require.NoError(t, err)
	require.NoError(t, u.SetScanID("abcdefghij0123456789"))
	return u, logs
}

func writeResults(t *testing.T, u *UploadWriter, count, size int) {
	t.Helper()
	for i := 0; i < count; i++ {
		require.NoError(t, u.Write(&output.ResultEvent{TemplateID: "t", Host: "h", Matched: strings.Repeat("a", size)}))
	}
}

func TestUploadErrorWhenServerRejectsEveryUpload(t *testing.T) {
	u, logs := newStatusUploadWriter(t, context.Background(), func(int32) int { return http.StatusUnauthorized })
	writeResults(t, u, 3, 1)
	u.Close()

	var uploadErr *UploadError
	require.ErrorAs(t, u.UploadError(), &uploadErr)
	require.Equal(t, 3, uploadErr.Failed)
	require.Zero(t, uploadErr.Uploaded)
	require.Equal(t, http.StatusUnauthorized, uploadErr.StatusCode)
	require.Contains(t, logs.String(), "3 of 3 scan results were not uploaded to cloud")
	require.NotContains(t, logs.String(), "Scan results uploaded to cloud")
}

func TestUploadErrorCountsOnlyLostResults(t *testing.T) {
	const size = 1500 * 1024 // two results fill a chunk

	t.Run("one chunk rejected", func(t *testing.T) {
		u, logs := newStatusUploadWriter(t, context.Background(), func(n int32) int {
			if n == 1 {
				return http.StatusUnauthorized
			}
			return http.StatusOK
		})
		writeResults(t, u, 6, size)
		u.Close()

		var uploadErr *UploadError
		require.ErrorAs(t, u.UploadError(), &uploadErr)
		require.Equal(t, 2, uploadErr.Failed)
		require.Equal(t, 4, uploadErr.Uploaded)
		require.Equal(t, http.StatusUnauthorized, uploadErr.StatusCode)
		require.Contains(t, logs.String(), "4 Scan results uploaded to cloud")
	})

	t.Run("every chunk accepted", func(t *testing.T) {
		u, logs := newStatusUploadWriter(t, context.Background(), func(int32) int { return http.StatusOK })
		writeResults(t, u, 6, size)
		u.Close()
		require.NoError(t, u.UploadError())
		require.Contains(t, logs.String(), "6 Scan results uploaded to cloud")
	})
}

func TestUploadErrorWhenContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	u, _ := newStatusUploadWriter(t, ctx, func(int32) int { return http.StatusOK })
	cancel()
	<-u.done
	writeResults(t, u, 20, 1)
	u.Close()

	var uploadErr *UploadError
	require.ErrorAs(t, u.UploadError(), &uploadErr)
	require.Equal(t, 20, uploadErr.Failed)
	require.ErrorIs(t, uploadErr, context.Canceled)
}
