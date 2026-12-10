package offlinehttp

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/excludematchers"
)

// newExcludeMatchersRequest returns an offline-http request with one named word
// matcher, the same shape a response template holds.
func newExcludeMatchersRequest() *Request {
	return &Request{Operators: &operators.Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"Welcome"},
			Name:  "welcome-word",
		}},
	}}
}

func excludeMatchersResponseData() map[string]interface{} {
	return map[string]interface{}{
		"response":       "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nWelcome to the test server",
		"body":           "Welcome to the test server",
		"header":         "HTTP/1.1 200 OK\r\nContent-Type: text/html",
		"status_code":    200,
		"content_length": len("Welcome to the test server"),
	}
}

func runCompiledOperators(t *testing.T, request *Request) bool {
	t.Helper()

	data := excludeMatchersResponseData()
	for _, operator := range request.compiledOperators {
		if _, ok := operator.Execute(data, request.Match, request.Extract, false); ok {
			return true
		}
	}
	return false
}

// TestOfflineHTTPExcludeMatchersDropsMatcher covers -em on a response template:
// the matcher is excluded, so the template must not report a result.
func TestOfflineHTTPExcludeMatchersDropsMatcher(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	templateID := "offline-exclude-matchers"
	request := newExcludeMatchersRequest()

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	executerOpts.ExcludeMatchers = excludematchers.New([]string{templateID + ":welcome-word"})

	require.NoError(t, request.Compile(executerOpts), "could not compile offline http request")
	require.False(t, runCompiledOperators(t, request), "an excluded matcher still reported a result")
}

// TestOfflineHTTPWithoutExcludeMatchersMatches is the control: the same request
// with no -em reports the matcher, so the test above fails only because of -em.
func TestOfflineHTTPWithoutExcludeMatchersMatches(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := newExcludeMatchersRequest()

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-exclude-matchers",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	require.NoError(t, request.Compile(executerOpts), "could not compile offline http request")
	require.True(t, runCompiledOperators(t, request), "the matcher did not report a result without -em")
}
