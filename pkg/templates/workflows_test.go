package templates

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// partialReadCatalog returns readable matches together with the error from a
// directory it could not read.
type partialReadCatalog struct {
	matches []string
}

func (*partialReadCatalog) OpenFile(string) (io.ReadCloser, error) { return nil, os.ErrNotExist }
func (c *partialReadCatalog) GetTemplatePath(string) ([]string, error) {
	return c.matches, os.ErrPermission
}
func (*partialReadCatalog) GetTemplatesPath([]string) ([]string, map[string]error) {
	return nil, nil
}
func (*partialReadCatalog) ResolvePath(string, string) (string, error) { return "", nil }

// TestCatalogFindsTemplateKeepsMatchesFromAPartialRead guards the "is it found"
// answer: a lookup that returns files and an error for one unreadable directory
// still found those files, and treating them as missing would send the step to
// the workflow-relative fallback and load a different selection.
func TestCatalogFindsTemplateKeepsMatchesFromAPartialRead(t *testing.T) {
	require.True(t, catalogFindsTemplate(&partialReadCatalog{matches: []string{"/templates/a.yaml"}}, "a.yaml"))
	require.False(t, catalogFindsTemplate(&partialReadCatalog{}, "a.yaml"))
}
