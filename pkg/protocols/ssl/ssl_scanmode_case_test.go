package ssl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
)

// The scan-mode check ignores case, so a template with "ZTLS" passes it.
// Compile has to treat the value the same way afterwards and hand tlsx the
// lower case name it knows.
func TestSSLScanModeIsCaseInsensitive(t *testing.T) {
	for _, mode := range []string{"AUTO", "Ztls", "CTLS"} {
		t.Run(mode, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.ExecutionId = "ssl-scanmode-case-" + mode
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			request := &Request{Address: "{{Host}}:{{Port}}", ScanMode: mode}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "testing-ssl-scanmode-case",
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			require.NoError(t, request.Compile(executerOpts))
			require.Equal(t, strings.ToLower(mode), request.ScanMode)
		})
	}
}

// With a proxy, openssl mode must fall back to auto whatever the case of the
// value, because s_client would dial the target directly.
func TestSSLOpenSSLModeFallsBackWithProxyAnyCase(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "ssl-openssl-proxy-case-test"
	options.AliveSocksProxy = "socks5://127.0.0.1:1080"
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{Address: "{{Host}}:{{Port}}", ScanMode: "OpenSSL"}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-ssl-openssl-proxy-case",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))
	require.Equal(t, "auto", request.ScanMode)
}
