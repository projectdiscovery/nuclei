package installer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A .new-additions body that cannot be read to the end must fail instead of
// returning the templates read so far as if the list were complete: a silent
// partial list makes an upgrade skip templates.
func TestGetNewAdditionsUnreadableLineFails(t *testing.T) {
	body := "http/cves/a.yaml\n" + strings.Repeat("a", 128*1024) + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := newAdditionsURLFormat
	newAdditionsURLFormat = srv.URL + "/%s/.new-additions"
	t.Cleanup(func() { newAdditionsURLFormat = old })

	got, err := getNewAdditionsFileFromGitHub("v10.0.0")
	require.Error(t, err)
	require.Empty(t, got)
}
