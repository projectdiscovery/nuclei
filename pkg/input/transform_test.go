package input

import (
	"runtime"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/stretchr/testify/require"
)

func TestTransformPinned(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err, "could not create hybrid map")
	defer func() {
		_ = hm.Close()
	}()
	helper := &Helper{InputsHTTP: hm}

	_ = hm.Set(ProbeKey("app.test", ""), []byte("http://app.test"))
	_ = hm.Set(ProbeKey("app.test", "127.0.0.2"), []byte("https://app.test"))

	require.Equal(t, "https://app.test", helper.TransformPinned("app.test", "127.0.0.2", templateTypes.HTTPProtocol), "the probe made through the pinned ip")
	require.Equal(t, "http://app.test", helper.TransformPinned("app.test", "", templateTypes.HTTPProtocol), "an unpinned input")
	require.Equal(t, "app.test", helper.TransformPinned("app.test", "127.0.0.3", templateTypes.HTTPProtocol), "an ip without a probe of its own does not take the unpinned result")
	require.Equal(t, "app.test", helper.TransformPinned("app.test", "127.0.0.2", templateTypes.DNSProtocol), "a protocol that is not probed")
	require.NotEqual(t, ProbeKey("u.example@192.0.2.10", ""), ProbeKey("u.example", "192.0.2.10"), "an input holding an @ does not collide with a pinned one")
}

func TestConvertInputToType(t *testing.T) {
	helper := &Helper{}

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err, "could not create hybrid map")
	helper.InputsHTTP = hm
	defer func() {
		_ = hm.Close()
	}()

	_ = hm.Set("google.com", []byte("https://google.com"))

	tests := []struct {
		input       string
		inputType   inputType
		result      string
		defaultPort string
	}{
		// host
		{"google.com", typeHostOnly, "google.com", ""},
		{"google.com:443", typeHostOnly, "google.com", ""},
		{"https://google.com", typeHostOnly, "google.com", ""},
		{"https://google.com:443", typeHostOnly, "google.com", ""},
		{"http://[::1]", typeHostOnly, "::1", ""},
		{"https://[::1]:8443", typeHostOnly, "::1", ""},
		{"http://192.0.2.10", typeHostOnly, "192.0.2.10", ""},
		{"http://intranet", typeHostOnly, "intranet", ""},

		// url
		{"test.com", typeURL, "test.com", ""},
		{"google.com", typeURL, "https://google.com", ""},
		{"https://google.com", typeURL, "https://google.com", ""},

		// file
		{"google.com:443", typeFilepath, "", ""},
		{"https://google.com:443", typeFilepath, "", ""},
		{"/example/path", typeFilepath, "/example/path", ""},
		{"input_test.go", typeFilepath, "input_test.go", ""},
		{"../input", typeFilepath, "../input", ""},
		{"input_test.*", typeFilepath, "input_test.*", ""},

		// host-port
		{"google.com", typeHostWithPort, "google.com", ""},
		{"google.com:443", typeHostWithPort, "google.com:443", ""},
		{"https://google.com", typeHostWithPort, "google.com:443", ""},
		{"https://google.com:443", typeHostWithPort, "google.com:443", ""},
		// host-port with default port
		{"google.com", typeHostWithPort, "google.com:443", "443"},
		// host-port with default port and a URL input: the host must come from
		// the parsed URL, never from the raw input string
		{"http://google.com", typeHostWithPort, "google.com:443", "443"},
		{"http://google.com/path", typeHostWithPort, "google.com:443", "443"},
		{"http://192.0.2.10", typeHostWithPort, "192.0.2.10:443", "443"},
		{"http://localhost", typeHostWithPort, "localhost:443", "443"},
		{"http://[::1]", typeHostWithPort, "[::1]:443", "443"},
		{"http://intranet", typeHostWithPort, "intranet:443", "443"},
		{"http://intranet/path", typeHostWithPort, "intranet:443", "443"},
		{"http://intranet:8080", typeHostWithPort, "intranet:8080", "443"},
		// an explicit port always wins over the default port
		{"http://google.com:8443", typeHostWithPort, "google.com:8443", "443"},
		{"http://google.com:443", typeHostWithPort, "google.com:443", "443"},
		// without a default port the URL input is left alone
		{"http://google.com", typeHostWithPort, "http://google.com", ""},
		{"http://intranet", typeHostWithPort, "http://intranet", ""},
		{"https://google.com/path", typeHostWithPort, "google.com:443", ""},
		// an IPv6 literal in a https URL must not be double bracketed
		{"https://[::1]", typeHostWithPort, "[::1]:443", ""},

		// host with optional port
		{"google.com", typeHostWithOptionalPort, "google.com", ""},
		{"google.com:443", typeHostWithOptionalPort, "google.com:443", ""},
		// no port of its own: the request has the template port to take
		{"https://google.com", typeHostWithOptionalPort, "https://google.com", ""},
		// a URL with a port keeps its scheme: the request replaces a reserved
		// port that the scheme implied, and keeps one typed after a bare host
		{"https://google.com:443", typeHostWithOptionalPort, "https://google.com:443", ""},
		{"http://google.com:8080", typeHostWithOptionalPort, "http://google.com:8080", ""},
		{"http://[::1]:8080", typeHostWithOptionalPort, "http://[::1]:8080", ""},
		// host with optional port and default port
		{"google.com", typeHostWithOptionalPort, "google.com:443", "443"},
		{"http://google.com", typeHostWithOptionalPort, "google.com:443", "443"},

		// websocket derives the scheme like the other protocols derive the rest
		// of the target, so a bare host or an http(s) URL still runs
		{"google.com", typeWebsocket, "ws://google.com", ""},
		{"google.com:443", typeWebsocket, "ws://google.com:443", ""},
		{"https://google.com:443", typeWebsocket, "wss://google.com:443", ""},
		{"wss://google.com", typeWebsocket, "wss://google.com", ""},
	}

	for _, test := range tests {
		result := helper.convertInputToType(test.input, test.inputType, test.defaultPort)
		require.Equal(t, test.result, result, "could not get correct result %+v", test)
	}
}

func TestTransformFileProtocolSMB(t *testing.T) {
	t.Parallel()

	helper := NewHelper()

	preserved := []string{
		`smb://fs01/backup/`,
		`smb://fs01/backup/creds.txt`,
		`smb://auditor:secret@fs01:1445/backup/a.txt`,
		`smb://CORP;alice:p@fs01/share/x`,
		`SMB://user:pass@fs01/share/`,
		`smb://[::1]:445/share/a.txt`,
		`\\fs01\backup\`,
		`\\fs01\backup\docs\`,
		`\\fs01\backup\docs\a.txt`,
		`\\fs01\backup`,
		`//fs01/backup/docs/`,
	}
	for _, target := range preserved {
		require.Equal(t, target, helper.Transform(target, templateTypes.FileProtocol), "Transform(%q, file)", target)
		require.Equal(t, target, helper.TransformPinned(target, "10.0.0.1", templateTypes.FileProtocol), "TransformPinned(%q, file)", target)
	}

	// Non-SMB URLs with explicit ports and host:port targets are rejected
	// cross-platform via hasPort.
	rejected := []string{
		"http://example.com:8080/path",
		"https://example.com:8443/path",
		"ftp://example.com:21/a",
		"google.com:443",
	}
	for _, target := range rejected {
		require.Empty(t, helper.Transform(target, templateTypes.FileProtocol), "Transform(%q, file)", target)
	}

	// Portless non-SMB URLs are rejected on Unix; on Windows os.Stat returns
	// ERROR_INVALID_NAME which FileOrFolderExists treats as existing.
	if runtime.GOOS != "windows" {
		for _, target := range []string{
			"http://example.com/path",
			"ftp://example.com/a",
		} {
			require.Empty(t, helper.Transform(target, templateTypes.FileProtocol), "Transform(%q, file)", target)
		}
	}

	// Offline HTTP templates keep the existing typeFilepath behavior (no SMB
	// bypass) and reject smb:// URLs on Unix.
	for _, target := range []string{
		`smb://fs01/backup/`,
		`smb://auditor:secret@fs01:1445/backup/a.txt`,
	} {
		got := helper.Transform(target, templateTypes.OfflineHTTPProtocol)
		require.Equal(t, helper.convertInputToType(target, typeFilepath, ""), got, "Transform(%q, offline-http)", target)
		if runtime.GOOS != "windows" {
			require.Empty(t, got, "Transform(%q, offline-http)", target)
		}
	}
}
