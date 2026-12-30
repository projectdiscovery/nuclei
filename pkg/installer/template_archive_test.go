package installer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTemplateArchiveRejectsHTTPDowngradeRedirect(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plaintext-archive"))
	}))
	defer plain.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/archive.zip", http.StatusFound)
	}))
	defer tlsSrv.Close()

	u, err := url.Parse(tlsSrv.URL + "/zipball")
	require.NoError(t, err)

	base := tlsSrv.Client()
	client := &http.Client{
		Transport:     base.Transport,
		Timeout:       base.Timeout,
		CheckRedirect: checkTemplateArchiveRedirect,
	}

	_, err = downloadTemplateArchive(context.Background(), "v10.0.0", u, client)
	require.Error(t, err)
	require.Contains(t, err.Error(), "https")
}

func TestTemplateArchiveRejectsExcessiveRedirects(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL + "/loop")
	require.NoError(t, err)

	base := srv.Client()
	client := &http.Client{
		Transport:     base.Transport,
		Timeout:       base.Timeout,
		CheckRedirect: checkTemplateArchiveRedirect,
	}

	_, err = downloadTemplateArchive(context.Background(), "v10.0.0", u, client)
	require.Error(t, err)
	require.Contains(t, err.Error(), "redirect")
}

func TestTemplateArchiveAllowsHTTPSRedirect(t *testing.T) {
	self := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zipball" {
			http.Redirect(w, r, "/archive.zip", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-zip"))
	}))
	defer self.Close()

	su, err := url.Parse(self.URL + "/zipball")
	require.NoError(t, err)

	base := self.Client()
	client := &http.Client{
		Transport:     base.Transport,
		Timeout:       base.Timeout,
		CheckRedirect: checkTemplateArchiveRedirect,
	}

	got, err := downloadTemplateArchive(context.Background(), "v10.0.0", su, client)
	require.NoError(t, err)
	buf := make([]byte, got.Len())
	_, err = got.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "ok-zip", string(buf))
}

func TestTemplateArchiveRejectsOversizedBody(t *testing.T) {
	prev := maxTemplateArchiveSize
	maxTemplateArchiveSize = 16
	t.Cleanup(func() { maxTemplateArchiveSize = prev })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("z", 17)))
	}))
	defer srv.Close()

	su, err := url.Parse(srv.URL + "/zipball")
	require.NoError(t, err)

	base := srv.Client()
	client := &http.Client{
		Transport:     base.Transport,
		Timeout:       base.Timeout,
		CheckRedirect: checkTemplateArchiveRedirect,
	}

	_, err = downloadTemplateArchive(context.Background(), "v10.0.0", su, client)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeded maximum size")
}
