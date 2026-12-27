package templates

import (
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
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

// missingCatalog reports a path that is not there, the one case that resolves
// against the workflow.
type missingCatalog struct{}

func (*missingCatalog) OpenFile(string) (io.ReadCloser, error) { return nil, os.ErrNotExist }
func (*missingCatalog) GetTemplatePath(string) ([]string, error) {
	return nil, fmt.Errorf("%w in path %q", disk.ErrNoTemplatesFound, "a.yaml")
}
func (*missingCatalog) GetTemplatesPath([]string) ([]string, map[string]error) { return nil, nil }
func (*missingCatalog) ResolvePath(string, string) (string, error)             { return "", nil }

// TestCatalogFindsTemplateKeepsMatchesFromAPartialRead guards the "is it found"
// answer: a lookup that returns files and an error for one unreadable directory
// still found those files, and treating them as missing would send the step to
// the workflow-relative fallback and load a different selection.
func TestCatalogFindsTemplateKeepsMatchesFromAPartialRead(t *testing.T) {
	require.True(t, catalogFindsTemplate(&partialReadCatalog{matches: []string{"/templates/a.yaml"}}, "a.yaml"))
}

// TestCatalogFindsTemplateKeepsAPathItCannotRead guards the difference between a
// step whose path is missing and one whose path is there but unreadable: only the
// missing one resolves against the workflow, so the other keeps the path the
// loader reports the error for instead of loading a different selection quietly.
func TestCatalogFindsTemplateKeepsAPathItCannotRead(t *testing.T) {
	require.True(t, catalogFindsTemplate(&partialReadCatalog{}, "a.yaml"), "an unreadable path was treated as missing")
	require.False(t, catalogFindsTemplate(&missingCatalog{}, "a.yaml"), "a missing path was not resolved against the workflow")
}
