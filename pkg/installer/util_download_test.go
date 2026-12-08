package installer

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// TestGetNewAdditionsOversized pins that a .new-additions download above the
// response limit is rejected instead of being read without bounds.
func TestGetNewAdditionsOversized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, maxNewAdditionsResponseSize+1))
	}))
	defer srv.Close()
	old := newAdditionsURLFormat
	newAdditionsURLFormat = srv.URL + "/%s/.new-additions"
	t.Cleanup(func() { newAdditionsURLFormat = old })

	_, err := getNewAdditionsFileFromGitHub("v10.0.0")
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeded maximum size")
}

// TestGetNewAdditionsValid keeps the happy path pinned through the same
// download path.
func TestGetNewAdditionsValid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("http/cves/x.yaml\n\nnot-a-template.txt\ndns/y.yaml\n"))
	}))
	defer srv.Close()
	old := newAdditionsURLFormat
	newAdditionsURLFormat = srv.URL + "/%s/.new-additions"
	t.Cleanup(func() { newAdditionsURLFormat = old })

	got, err := getNewAdditionsFileFromGitHub("v10.0.0")
	require.NoError(t, err)
	require.Equal(t, []string{"http/cves/x.yaml", "dns/y.yaml"}, got)
}

// closeRecorder is a response body that counts Close calls.
type closeRecorder struct {
	io.Reader
	closed atomic.Int32
}

func (c *closeRecorder) Close() error {
	c.closed.Add(1)
	return nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// The download returns early on a bad status, an oversized body and a read
// error: every path must still close the response body.
func TestGetNewAdditionsClosesTheResponseBody(t *testing.T) {
	cases := map[string]struct {
		status  int
		body    io.Reader
		wantErr bool
	}{
		"success":      {http.StatusOK, strings.NewReader("http/cves/x.yaml\n"), false},
		"not found":    {http.StatusNotFound, strings.NewReader("404"), true},
		"oversized":    {http.StatusOK, bytes.NewReader(make([]byte, maxNewAdditionsResponseSize+1)), true},
		"read failure": {http.StatusOK, failingReader{}, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := &closeRecorder{Reader: tc.body}
			previous := retryableHttpClient
			t.Cleanup(func() { retryableHttpClient = previous })
			retryableHttpClient = retryablehttp.NewClient(retryablehttp.Options{
				RetryMax: 0,
				HttpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: tc.status, Body: body, Header: make(http.Header), Request: req, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, nil
				})},
			})

			_, err := getNewAdditionsFileFromGitHub("v10.0.0")
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.NotZero(t, body.closed.Load(), "the response body must be closed")
		})
	}
}
