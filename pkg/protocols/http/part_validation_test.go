package http

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

// newPartValidationRequest returns a request whose only matcher reads part.
func newPartValidationRequest(part string) *Request {
	return &Request{
		ID:     "part-validation",
		Path:   []string{"{{BaseURL}}"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  part,
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"needle"},
			}},
		},
	}
}

func compilePartValidationRequest(t *testing.T, request *Request) error {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	return request.Compile(executerOpts)
}

// TestCompileRejectsUnknownPart pins that a matcher naming a part the http
// protocol does not publish fails at load time. Such a matcher used to compile
// and then never match anything, which reads exactly like the response not
// carrying what the template looks for.
func TestCompileRejectsUnknownPart(t *testing.T) {
	for _, part := range []string{"totally_made_up", "cookies_from_response", "headers_from_response"} {
		t.Run(part, func(t *testing.T) {
			err := compilePartValidationRequest(t, newPartValidationRequest(part))
			require.Error(t, err)
			require.Contains(t, err.Error(), part)
			require.Contains(t, err.Error(), "http parts are:")
		})
	}
}

// TestCompileAcceptsPublishedParts keeps the published parts and the numbered
// copies req-condition exposes working.
func TestCompileAcceptsPublishedParts(t *testing.T) {
	for _, part := range []string{"", "body", "header", "all_headers", "status_code", "duration", "response", "body_1", "status_code_2"} {
		t.Run(part, func(t *testing.T) {
			require.NoError(t, compilePartValidationRequest(t, newPartValidationRequest(part)))
		})
	}
}
