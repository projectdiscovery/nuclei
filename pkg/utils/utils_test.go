package utils

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/stretchr/testify/require"
)

func TestUnwrapError(t *testing.T) {
	require.Equal(t, nil, UnwrapError(nil))

	errOne := fmt.Errorf("error one")
	require.Equal(t, errOne, UnwrapError(errOne))

	errTwo := fmt.Errorf("error with error: %w", errOne)
	require.Equal(t, errOne, UnwrapError(errTwo))

	errThree := fmt.Errorf("error with error: %w", errTwo)
	require.Equal(t, errOne, UnwrapError(errThree))
}

func TestReaderFromPathOrURLStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.yaml":
			_, _ = w.Write([]byte("id: test"))
		case "/forbidden.yaml":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	reader, err := ReaderFromPathOrURL(server.URL+"/ok.yaml", nil)
	require.NoError(t, err)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.Equal(t, "id: test", string(data))

	for _, path := range []string{"/missing.yaml", "/forbidden.yaml"} {
		reader, err := ReaderFromPathOrURL(server.URL+path, nil)
		require.Error(t, err, path)
		require.Nil(t, reader, path)
		require.ErrorContains(t, err, server.URL+path)
	}
}

type stubValidatingCatalog struct {
	catalog.Catalog
	validate func(string) error
}

func (s stubValidatingCatalog) ValidateRemoteURL(rawURL string) error {
	return s.validate(rawURL)
}

func TestReaderFromPathOrURLValidatesRedirects(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("id: redirected-template"))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/download", http.StatusFound)
	}))
	defer redirectSrv.Close()

	deniedCatalog := stubValidatingCatalog{
		validate: func(rawURL string) error {
			return errors.New("redirect host blocked")
		},
	}
	reader, err := ReaderFromPathOrURL(redirectSrv.URL+"/step.yaml", deniedCatalog)
	require.ErrorContains(t, err, "redirect host blocked")
	require.Nil(t, reader)

	allowedCatalog := stubValidatingCatalog{
		validate: func(rawURL string) error {
			return nil
		},
	}
	reader, err = ReaderFromPathOrURL(redirectSrv.URL+"/step.yaml", allowedCatalog)
	require.NoError(t, err)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.Equal(t, "id: redirected-template", string(data))
}
