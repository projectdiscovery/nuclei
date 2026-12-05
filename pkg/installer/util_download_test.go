package installer

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
