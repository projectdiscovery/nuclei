package http

import (
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// The http connection is made by the execution's default dialer, so the cname
// lookup must use it too, even when the embedder supplied a CustomFastdialer.
func TestCompileKeepsTheDefaultDialerWithACustomFastdialer(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	custom, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer custom.Close()

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-http-dialer",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.CustomFastdialer = custom

	request := &Request{ID: "testing-http-dialer", Name: "testing", Path: []string{"{{BaseURL}}/"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	require.NoError(t, request.Compile(executerOpts))

	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	require.NotNil(t, dialers)
	require.NotSame(t, custom, request.dialer)
	require.Same(t, dialers.Fastdialer, request.dialer)
}
