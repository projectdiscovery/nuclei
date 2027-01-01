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

// TestValidatePathNameDenyRuleSurvivesDefaultExtensionDeny covers a listed
// extension next to a file-name deny rule: the default .zip exclusion must not
// hide secret.zip from its own rule, while other .zip files stay readable.
func TestValidatePathNameDenyRuleSurvivesDefaultExtensionDeny(t *testing.T) {
	request, dir, _ := newDenylistRequest(t, []string{"secret.zip"})
	request.extensions = map[string]struct{}{".zip": {}}
	request.denyExtensions = map[string]struct{}{".zip": {}}
	secret := filepath.Join(dir, "secret.zip")
	other := filepath.Join(dir, "other.zip")
	require.NoError(t, os.WriteFile(secret, []byte("hello"), 0o600))
	require.NoError(t, os.WriteFile(other, []byte("hello"), 0o600))

	require.False(t, request.validatePath(dir, secret, false), "secret.zip was accepted although its name is denied")
	require.True(t, request.validatePath(dir, other, false), "a listed .zip without a name rule was rejected")
}


// TestValidatePathMimeAllowlistRespectsPathDenylist ensures a denied directory
// or file name is not scanned when its content matches a MIME allowlist.
func TestValidatePathMimeAllowlistRespectsPathDenylist(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		Extensions: []string{"image/png"},
		MimeType:   true,
		DenyList:   []string{"private"},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"hello"},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-mime-denylist",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	dir := t.TempDir()
	privateDir := filepath.Join(dir, "private")
	publicDir := filepath.Join(dir, "public")
	require.NoError(t, os.MkdirAll(privateDir, 0o755))
	require.NoError(t, os.MkdirAll(publicDir, 0o755))

	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52}
	privatePNG := filepath.Join(privateDir, "secret.png")
	publicPNG := filepath.Join(publicDir, "logo.png")
	require.NoError(t, os.WriteFile(privatePNG, pngBytes, 0o600))
	require.NoError(t, os.WriteFile(publicPNG, pngBytes, 0o600))

	require.False(t, request.validatePath(dir, privatePNG, false), "denied directory must win over MIME allowlist")
	require.True(t, request.validatePath(dir, publicPNG, false), "allowed MIME outside denied directory must still match")
}

// TestValidatePathMimeDenylistWinsOverExtensionAllowlist ensures an explicit
// MIME denylist rule rejects files whose content matches the denied MIME even
// when their filename extension is in the extension allowlist.
func TestValidatePathMimeDenylistWinsOverExtensionAllowlist(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		Extensions: []string{".txt"},
		MimeType:   true,
		DenyList:   []string{"image/png"},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"hello"},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-mime-deny-over-ext",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	dir := t.TempDir()
	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52}
	disguised := filepath.Join(dir, "disguised.txt")
	plain := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(disguised, pngBytes, 0o600))
	require.NoError(t, os.WriteFile(plain, []byte("hello"), 0o600))

	require.False(t, request.validatePath(dir, disguised, false), "denied MIME type must reject disguised .txt file")
	require.True(t, request.validatePath(dir, plain, false), "plain .txt file must remain allowed")
}

// TestValidatePathDefaultExtensionDenylistDoesNotBlockMatchingDotfilesOrDirs
// ensures default extension denylist entries (such as .png or .lock) only deny
// matching file extensions and do not act as filename or directory deny rules.
func TestValidatePathDefaultExtensionDenylistDoesNotBlockMatchingDotfilesOrDirs(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	t.Run("dotfile matching default denylist with mime allowlist", func(t *testing.T) {
		request := &Request{
			Extensions: []string{"image/png"},
			MimeType:   true,
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"hello"},
			}}},
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "file-default-denylist-dotfile",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
		})
		require.NoError(t, request.Compile(executerOpts))

		dir := t.TempDir()
		pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52}
		dotPNG := filepath.Join(dir, ".png")
		require.NoError(t, os.WriteFile(dotPNG, pngBytes, 0o600))

		require.True(t, request.validatePath(dir, dotPNG, false), "dotfile .png matching allowed MIME type must not be blocked by default extension denylist")
	})

	t.Run("directory matching default denylist with extension allowlist", func(t *testing.T) {
		request, dir, _ := newDenylistRequest(t, nil)
		lockDir := filepath.Join(dir, ".lock")
		require.NoError(t, os.MkdirAll(lockDir, 0o755))
		cfg := filepath.Join(lockDir, "config.txt")
		require.NoError(t, os.WriteFile(cfg, []byte("hello"), 0o600))

		require.True(t, request.validatePath(dir, cfg, false), "file inside .lock directory must not be blocked by default extension denylist")
	})
}
