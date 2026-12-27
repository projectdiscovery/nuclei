package runner

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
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

// -proxy expands a list file before collectProxies sees it, so the trim and the
// comment skip have to apply to every value, not only inside readProxyFile.
func TestCollectProxiesHandlesFlagExpandedValues(t *testing.T) {
	proxies, dropped, err := collectProxies([]string{"# my proxies", "  http://127.0.0.1:8080  ", "", "socks5://127.0.0.1:1080"})
	require.NoError(t, err)
	require.Empty(t, dropped)
	require.Equal(t, []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"}, proxies)
}

// A list that is already in the expected shape has to come back unchanged.
func TestCollectProxiesKeepsAValidList(t *testing.T) {
	proxies, dropped, err := collectProxies([]string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"})
	require.NoError(t, err)
	require.Empty(t, dropped)
	require.Equal(t, []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080"}, proxies)
}

// An entry that cannot be dialed is dropped and named, and the run keeps the
// entries that can be dialed instead of stopping on the bad one.
func TestCollectProxiesSkipsAnEntryItCannotDial(t *testing.T) {
	for _, invalid := range []string{"http://", "127.0.0.1:8080", "ftp://127.0.0.1:21"} {
		proxies, dropped, err := collectProxies([]string{invalid, "http://127.0.0.1:8080"})
		require.NoError(t, err, invalid)
		require.Equal(t, []string{"http://127.0.0.1:8080"}, proxies, invalid)
		require.Equal(t, []string{invalid}, dropped, invalid)
	}
}

// With nothing usable left the run stops, and the message carries no password.
func TestCollectProxiesRedactsCredentialsWhenNothingIsUsable(t *testing.T) {
	_, _, err := collectProxies([]string{"socks4://user:secret@127.0.0.1:1080"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	require.Contains(t, err.Error(), "socks4://user:xxxxx@127.0.0.1:1080")
}

// The same rule for the message the replay proxy gets.
func TestValidateProxyURLRedactsCredentials(t *testing.T) {
	err := validateProxyURL("socks4://user:secret@127.0.0.1:1080", "proxy")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
}

// A file with nothing usable in it says so, instead of reporting a probe
// failure against an empty list.
func TestCollectProxiesReportsAFileWithNoEntries(t *testing.T) {
	path := writeProxyFile(t, "# only comments\r\n\r\n")

	_, _, err := collectProxies([]string{path})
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

// One bad entry next to a live one: the run goes on with the live proxy, and
// its password never reaches the log.
func TestLoadProxyServersUsesTheLiveProxyNextToABadEntry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	options := &types.Options{
		Proxy:   goflags.StringSlice{"socks4://user:secret@127.0.0.1:1080", server.URL},
		Timeout: 5,
		Logger:  &gologger.Logger{},
	}

	require.NoError(t, loadProxyServers(options))
	require.Equal(t, server.URL, options.AliveHttpProxy)
}

// With nothing usable the run stops, and the message names the value with the
// password removed.
func TestLoadProxyServersStopsWhenNoProxyIsUsable(t *testing.T) {
	options := &types.Options{
		Proxy:   goflags.StringSlice{"http://"},
		Timeout: 5,
		Logger:  &gologger.Logger{},
	}

	err := loadProxyServers(options)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no usable proxy: http://")
	require.NotContains(t, err.Error(), "secret")
}

// The verbose line naming the selected proxy must not carry its password:
// -v output ends up in CI logs and bug reports. The proxy that is actually
// used keeps the credentials, only the log line is redacted. Both branches
// that log a selected proxy are covered, HTTP and SOCKS5.
func TestLoadProxyServersDoesNotLogProxyPassword(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			parsed, err := url.Parse(server.URL)
			require.NoError(t, err)
			parsed.Scheme = scheme
			parsed.User = url.UserPassword("user", "secret")
			proxy := parsed.String()

			writer := &directoryLogWriter{}
			logger := &gologger.Logger{}
			logger.SetFormatter(formatter.NewCLI(true))
			logger.SetWriter(writer)
			logger.SetMaxLevel(levels.LevelVerbose)

			options := &types.Options{
				Proxy:   goflags.StringSlice{proxy},
				Timeout: 5,
				Logger:  logger,
			}

			require.NoError(t, loadProxyServers(options))
			if scheme == "socks5" {
				require.Equal(t, proxy, options.AliveSocksProxy)
				require.Empty(t, options.AliveHttpProxy)
			} else {
				require.Equal(t, proxy, options.AliveHttpProxy)
				require.Empty(t, options.AliveSocksProxy)
			}

			log := strings.Join(writer.records, "\n")
			require.Contains(t, log, "xxxxx")
			require.NotContains(t, log, "secret")
		})
	}
}

// A proxy given without a scheme parses with the user name as the scheme, so
// the error for it must still drop the password.
func TestLoadProxyServersRedactsProxyWithoutScheme(t *testing.T) {
	proxy := url.UserPassword("user", "secret").String() + "@proxy.example.com:8080"
	options := &types.Options{
		Proxy:   goflags.StringSlice{proxy},
		Timeout: 5,
		Logger:  &gologger.Logger{},
	}

	err := loadProxyServers(options)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no usable proxy: xxxxx@proxy.example.com:8080")
	require.NotContains(t, err.Error(), "secret")
}
