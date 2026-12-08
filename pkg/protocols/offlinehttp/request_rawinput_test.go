package offlinehttp //nolint:testpackage // it builds the unexported Request

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// In raw input mode an SDK caller can hand over a bare response, which has no
// request. Deriving the URL from it must not panic on the nil request.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestExecuteRawInputBareResponseHasNoRequest(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-raw-bare",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "offline-raw-bare"},
	})
	ops := &operators.Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"hello"},
		}},
	}
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}

	request := &Request{}
	require.NoError(t, request.Compile(executerOpts))

	bareResponse := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
	input := contextargs.NewWithInput(t.Context(), "raw-input")

	var matched int
	require.NotPanics(t, func() {
		err := request.executeRawInput(bareResponse, "", input, func(event *output.InternalWrappedEvent) {
			matched += len(event.Results)
		})
		require.NoError(t, err)
	})
	require.Equal(t, 1, matched)
}
