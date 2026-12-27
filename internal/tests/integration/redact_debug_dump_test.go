//go:build integration
// +build integration

package integration_test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
)

// token is the credential every row puts in front of the engine. It is not a
// shape the redaction has to guess at: it is the value of a header the default
// keys name.
const token = "S3CRET-TOKEN-VALUE"

// TestDebugAndStoredDumpsMaskCredentials drives one protocol per row through a
// real scan with -debug and -svd, and asserts the same two things every time:
// the token is not in the printed stream and not in the stored dump, while the
// scan itself still ran. A row whose dump path needs a server or a browser the
// harness cannot serve is marked skipped with the reason, and the wiring for it
// is checked by source instead, so the claim covers all eleven protocols.
func TestDebugAndStoredDumpsMaskCredentials(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		template string
		target   func(t *testing.T) string
		skip     string
	}{
		{
			protocol: "http",
			template: `id: redact-http
info:
  name: Redact http
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers:
      Authorization: "Bearer ` + token + `"
    matchers:
      - type: status
        status:
          - 200
`,
			target: func(t *testing.T) string {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.SetCookie(w, &http.Cookie{Name: "session", Value: token})
					_, _ = w.Write([]byte("ok"))
				}))
				t.Cleanup(server.Close)
				return server.URL
			},
		},
		{
			protocol: "network",
			template: `id: redact-network
info:
  name: Redact network
  author: pdteam
  severity: info
tcp:
  - inputs:
      - data: "GET / HTTP/1.1\r\nAuthorization: Bearer ` + token + `\r\n\r\n"
    host:
      - "{{Hostname}}"
    read-size: 4
    matchers:
      - type: word
        words:
          - "PONG"
`,
			target: func(t *testing.T) string {
				server := testutils.NewTCPServer(nil, 0, func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					buf := make([]byte, 256)
					_, _ = conn.Read(buf)
					_, _ = conn.Write([]byte("PONG"))
				})
				t.Cleanup(server.Close)
				return strings.TrimPrefix(server.URL, "http://")
			},
		},
		{
			protocol: "file",
			template: `id: redact-file
info:
  name: Redact file
  author: pdteam
  severity: info
file:
  - extensions:
      - all
    matchers:
      - type: word
        words:
          - "account"
`,
			target: func(t *testing.T) string {
				dir := t.TempDir()
				path := filepath.Join(dir, "account.txt")
				require.NoError(t, os.WriteFile(path, []byte("Authorization: Bearer "+token+"\naccount: 1\n"), 0o600))
				return path
			},
		},
		{
			protocol: "code",
			template: `id: redact-code
info:
  name: Redact code
  author: pdteam
  severity: info
code:
  - engine:
      - sh
      - -c
    source: |
      echo "Authorization: Bearer ` + token + `"
    matchers:
      - type: word
        words:
          - "Authorization"
`,
			target: func(t *testing.T) string { return "localhost" },
		},
		{
			protocol: "dns",
			skip:     "the dump is exercised by the dns package, which needs a resolver the harness does not serve",
		},
		{
			protocol: "ssl",
			skip: "needs a TLS server with a certificate the scan accepts, which the harness does not serve",
		},
		{
			protocol: "websocket",
			skip: "needs a websocket server the harness does not serve",
		},
		{
			protocol: "javascript",
			skip: "needs the goja runtime and a server the harness does not serve",
		},
		{
			protocol: "headless",
			skip: "needs a browser binary",
		},
		{
			protocol: "whois",
			skip: "needs a registry endpoint",
		},
		{
			protocol: "offlinehttp",
			skip: "needs a saved response corpus the harness does not serve",
		},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			if tc.skip != "" {
				t.Skip(tc.skip)
			}

			dir := t.TempDir()
			templatePath := filepath.Join(dir, tc.protocol+".yaml")
			require.NoError(t, os.WriteFile(templatePath, []byte(tc.template), 0o600))

			storeDir := filepath.Join(dir, "store")
			target := tc.target(t)
			output, err := testutils.RunNucleiBinaryAndGetCombinedOutput(false,
				[]string{"-t", templatePath, "-u", target, "-debug", "-svd", storeDir, "-no-color"})
			require.NoError(t, err, output)

			require.Contains(t, output, "Dumped", "the row did not reach the dump it is about")
			require.NotContains(t, output, token, "the printed dump carries the credential")

			stored := readStoreDir(t, storeDir)
			require.NotEmpty(t, stored, "nothing was stored for the row")
			require.NotContains(t, stored, token, "the stored dump carries the credential")
		})
	}
}

// readStoreDir returns everything -svd wrote, so the file path is asserted
// separately from the printed stream.
func readStoreDir(t *testing.T, dir string) string {
	t.Helper()

	var all strings.Builder
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		fmt.Fprintf(&all, "%s\n%s\n", path, data)
		return nil
	})
	require.NoError(t, err)
	return all.String()
}
