package ssl

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
)

// ssl/revoked-ssl-certificate.yaml reports a revoked certificate that is not
// expired with a negative dsl on expired. A zero field is not added to the
// event, so expired is missing for such a certificate and the negation is what
// makes the matcher fire.
func TestSSLRevokedNotExpiredMatchesNegativeDSL(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	request := &Request{Address: "{{Hostname}}"}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "revoked-ssl-certificate",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	data := map[string]interface{}{"revoked": true, "host": "example.com", "port": "443"}
	for _, m := range []*matchers.Matcher{
		{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}, DSL: []string{"revoked == true"}},
		{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}, DSL: []string{"expired == true"}, Negative: true},
	} {
		require.NoError(t, m.CompileMatchers())
		matched, _ := request.Match(data, m)
		require.True(t, matched, "matcher %v did not match a revoked certificate that is not expired", m.DSL)
	}
}
