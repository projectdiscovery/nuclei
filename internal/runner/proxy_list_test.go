package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// writeProxyFile writes a proxy list file with the given raw bytes and
// returns its path.
func writeProxyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxies.txt")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// An indented list, or one with a comment header, used to fail the whole run:
// the line was kept as written and url.Parse rejected the padding. A carriage
// return is not part of this: both readers use bufio.ScanLines, which strips
// it, so a list saved on Windows already worked.
func TestReadProxyFileTrimsLinesAndSkipsComments(t *testing.T) {
	path := writeProxyFile(t, "# proxies\r\n\r\n  http://127.0.0.1:8080  \r\n\tsocks5://127.0.0.1:1080\t\r\n")

	proxies, err := readProxyFile(path)
	require.NoError(t, err)
	require.Equal(t, []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"}, proxies)
}

// A list that is already in the expected shape has to come back unchanged.
func TestCollectProxiesKeepsAValidList(t *testing.T) {
	proxies, err := collectProxies([]string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"})
	require.NoError(t, err)
	require.Equal(t, []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"}, proxies)
}

// A malformed entry is reported by value, with the same rule the replay proxy
// is held to, instead of failing later inside the connectivity probe.
func TestCollectProxiesRejectsMalformedEntries(t *testing.T) {
	for _, invalid := range []string{"http://", "127.0.0.1:8080", "ftp://127.0.0.1:21"} {
		_, err := collectProxies([]string{invalid})
		require.Error(t, err, invalid)
		require.Contains(t, err.Error(), invalid, "the message names the value")
	}
	// a value that parses but cannot be dialed gets the scheme message
	for _, invalid := range []string{"http://", "ftp://127.0.0.1:21"} {
		_, err := collectProxies([]string{invalid})
		require.Contains(t, err.Error(), "want an http, https or socks5 URL", invalid)
	}
}

// A file with nothing usable in it says so, instead of reporting a probe
// failure against an empty list.
func TestCollectProxiesReportsAFileWithNoEntries(t *testing.T) {
	path := writeProxyFile(t, "# only comments\r\n\r\n")

	_, err := collectProxies([]string{path})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no proxies found in "+path)
}

// The whole path, as the flag reaches it: an indented list with a comment
// header has to select the proxy it names.
func TestLoadProxyServersReadsAPaddedProxyList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	path := writeProxyFile(t, "# proxies\r\n  "+server.URL+"  \r\n")
	options := &types.Options{
		Proxy:   goflags.StringSlice{path},
		Timeout: 5,
		Logger:  &gologger.Logger{},
	}

	require.NoError(t, loadProxyServers(options))
	require.Equal(t, server.URL, options.AliveHttpProxy)
}

// A proxy with no host cannot be dialed, and the message has to match the one
// the replay proxy gives for the same value.
func TestLoadProxyServersRejectsAProxyWithoutHost(t *testing.T) {
	options := &types.Options{
		Proxy:   goflags.StringSlice{"http://"},
		Timeout: 5,
		Logger:  &gologger.Logger{},
	}

	err := loadProxyServers(options)
	require.Error(t, err)
	require.Contains(t, err.Error(), `invalid proxy "http://": want an http, https or socks5 URL`)
}
