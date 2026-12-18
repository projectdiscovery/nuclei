package loader

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// TestMetadataStampedBeforeTheParse covers a file replaced while it is being
// parsed. The entry records the stat taken before the read, so the replacement
// leaves it describing bytes the file no longer holds: the next lookup sees the
// mismatch and reads the file again, instead of pairing the parse of the old
// bytes with the new file's stamp.
func TestMetadataStampedBeforeTheParse(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "raced.yaml")
	original := "id: raced\ninfo:\n  name: Raced\n  author: pdteam\n  severity: info\n"
	require.NoError(t, os.WriteFile(templatePath, []byte(original), 0o600))

	// The stat the loader takes before it reads the file.
	stamp := stampTemplateFile(templatePath)
	require.True(t, stamp.ok)

	// The file is replaced while the parse runs, with other content and a
	// different stamp.
	replacement := "id: raced\ninfo:\n  name: Raced replacement\n  author: pdteam\n  severity: info\n"
	require.NoError(t, os.WriteFile(templatePath, []byte(replacement), 0o600))
	info, err := os.Stat(templatePath)
	require.NoError(t, err)
	later := info.ModTime().Add(time.Hour)
	require.NoError(t, os.Chtimes(templatePath, later, later))

	metadataIndex, err := index.NewIndex(t.TempDir())
	require.NoError(t, err)
	store := &Store{
		config:        &Config{ExecutorOptions: &protocols.ExecutorOptions{Parser: templates.NewParser()}},
		metadataIndex: metadataIndex,
	}

	metadata := store.cacheValidatedMetadata(templatePath, &templates.Template{ID: "raced"}, []byte(original), stamp)
	require.NotNil(t, metadata)
	require.False(t, metadata.IsValid(),
		"an entry stamped before the parse cannot describe the file that replaced it")
}
