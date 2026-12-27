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

// TestValidatePathMimeTypeNextToExtension covers a template that names both an
// extension and a mime type to match. Extensions is documented as a list of
// "extensions or mime types", so a file of the listed mime type has to be
// accepted even though its extension is not in the list.
func TestValidatePathMimeTypeNextToExtension(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		Extensions: []string{".txt", "application/pdf"},
		MimeType:   true,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-mime-mix",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	request.Operators = operators.Operators{Matchers: []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"hello"},
	}}}
	require.NoError(t, request.Compile(executerOpts))
	require.Contains(t, request.mimeTypesChecks, "application/pdf")

	dir := t.TempDir()

	pdf := filepath.Join(dir, "report.pdf")
	require.NoError(t, os.WriteFile(pdf, []byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n"), 0o600))
	require.True(t, request.validatePath(dir, pdf, false), "a listed mime type was ignored because the extension list also holds an extension")

	text := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(text, []byte("hello"), 0o600))
	require.True(t, request.validatePath(dir, text, false), "a listed extension was rejected")

	// control: a file that matches neither the extension nor the mime list is
	// still rejected while the extension filter is active
	blob := filepath.Join(dir, "blob.bin")
	require.NoError(t, os.WriteFile(blob, []byte("hello"), 0o600))
	require.False(t, request.validatePath(dir, blob, false), "a file matching neither list was accepted")
}

// TestValidatePathMimeOnlyRejectsNonMatching covers a template that lists only
// a mime type: a file whose content does not match it must be rejected even
// when its extension is not on the default denylist.
func TestValidatePathMimeOnlyRejectsNonMatching(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		Extensions: []string{"image/png"},
		MimeType:   true,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-mime-only",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	request.Operators = operators.Operators{Matchers: []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"hello"},
	}}}
	require.NoError(t, request.Compile(executerOpts))

	dir := t.TempDir()

	text := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(text, []byte("hello"), 0o600))
	require.False(t, request.validatePath(dir, text, false), "a mime-only list accepted a file of another type")

	png := filepath.Join(dir, "logo.png")
	require.NoError(t, os.WriteFile(png, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52}, 0o600))
	require.True(t, request.validatePath(dir, png, false), "a matching mime type was rejected")
}
