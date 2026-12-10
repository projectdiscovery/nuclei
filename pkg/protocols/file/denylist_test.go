package file

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
)

func newDenylistRequest(t *testing.T, denyList []string) (*Request, string, string) {
	t.Helper()

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{Extensions: []string{".txt"}, DenyList: denyList}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-denylist",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	request.Operators = operators.Operators{Matchers: []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"hello"},
	}}}
	require.NoError(t, request.Compile(executerOpts))

	dir := t.TempDir()
	item := filepath.Join(dir, "secret.txt")
	require.NoError(t, os.WriteFile(item, []byte("hello"), 0o600))
	return request, dir, item
}

// TestValidatePathDenylistWinsOverExtensionFilter covers a template that names
// an extension to match and a file to deny: the deny rule decides, even though
// the extension matches.
func TestValidatePathDenylistWinsOverExtensionFilter(t *testing.T) {
	request, dir, item := newDenylistRequest(t, []string{"secret.txt"})

	require.False(t, request.validatePath(dir, item, false), "a denied file was accepted because its extension is in the match list")
}

// TestValidatePathExtensionFilterWithoutDeny is the control: the same file with
// no deny rule is accepted.
func TestValidatePathExtensionFilterWithoutDeny(t *testing.T) {
	request, dir, item := newDenylistRequest(t, nil)

	require.True(t, request.validatePath(dir, item, false), "the extension filter rejected a file it should match")
}
