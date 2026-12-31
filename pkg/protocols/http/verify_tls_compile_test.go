package http

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/stretchr/testify/require"
)

// TestVerifyTLSRefusesRawHTTPRequests checks that unsafe and pipeline
// requests, which go through rawhttp and cannot verify a certificate, do not
// compile with -verify-tls, and that they and a plain request compile without.
func TestVerifyTLSRefusesRawHTTPRequests(t *testing.T) {
	requests := map[string]func() *Request{
		"unsafe": func() *Request {
			return &Request{Unsafe: true, Raw: []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"}}
		},
		"pipeline": func() *Request {
			return &Request{Pipeline: true, Raw: []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"}}
		},
		"plain": func() *Request {
			return &Request{Path: []string{"{{BaseURL}}/"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
		},
	}
	for name, build := range requests {
		for _, verify := range []bool{false, true} {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name() + name + map[bool]string{true: "-on", false: "-off"}[verify])
			options.VerifyTLS = verify
			testutils.Init(options)
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "verify-tls-" + name,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "verify-tls-" + name},
			})
			err := build().Compile(executerOpts)
			testutils.Cleanup(options)
			if verify && name != "plain" {
				require.ErrorContains(t, err, "not run with -verify-tls", "%s with -verify-tls", name)
				continue
			}
			require.NoError(t, err, "%s, verify-tls=%v", name, verify)
		}
	}
}
