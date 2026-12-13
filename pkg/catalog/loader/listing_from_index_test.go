package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	metadataindex "github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

func listingTemplateSource(id, name string) string {
	return "id: " + id + `

info:
  name: ` + name + `
  author: pdteam
  severity: info
  tags: listing
  description: Listing template description

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - "listing"
`
}

// listingStore returns a store that lists templates, over root, with its own
// parser and its own view of index.
func listingStore(t *testing.T, root string, index *metadataindex.Index) *Store {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.TemplateList = true

	store, err := New(&Config{
		Catalog:         disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: templates.NewParser()},
		Logger:          options.Logger,
		MetadataIndex:   index,
	})
	require.NoError(t, err, "could not create loader")

	store.finalTemplates = []string{root}
	return store
}

func listedIDs(store *Store) []string {
	ids := make([]string, 0, len(store.Templates()))
	for _, template := range store.Templates() {
		ids = append(ids, template.ID)
	}
	return ids
}

// A listing shows a template's id, name, authors, tags and severity, which the
// metadata index already holds for the file as it is now. It is answered from
// the index, so a template whose content no longer parses still lists with the
// metadata of the file the index describes, and a template whose file changed
// since the index was written is read and parsed as before.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestLoadTemplatesOnlyMetadataAnswersFromTheIndex(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first.yaml")
	second := filepath.Join(root, "second.yaml")
	require.NoError(t, os.WriteFile(first, []byte(listingTemplateSource("listing-first", "Listing First")), 0o600))
	require.NoError(t, os.WriteFile(second, []byte(listingTemplateSource("listing-second", "Listing Second")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")

	// the first listing writes the index
	firstStore := listingStore(t, root, index)
	require.NoError(t, firstStore.LoadTemplatesOnlyMetadata())
	t.Logf("after first load: templates=%d index=%d", len(firstStore.Templates()), index.Size())
	secondStore := listingStore(t, root, index)
	require.NoError(t, secondStore.LoadTemplatesOnlyMetadata())
	t.Logf("after second load: templates=%d", len(secondStore.Templates()))
	require.ElementsMatch(t, []string{"listing-first", "listing-second"}, listedIDs(secondStore))

	// rewrite the first template with content of the same length that is not a
	// template, and put its modification time back, so the index entry still
	// describes the file as it is now
	info, err := os.Stat(first)
	require.NoError(t, err, "could not stat the template")
	original, err := os.ReadFile(first)
	require.NoError(t, err, "could not read the template")
	broken := "id: [listing-first" + strings.Repeat(" ", len(original)-len("id: [listing-first"))
	require.Len(t, broken, len(original), "the rewrite keeps the size the index recorded")
	require.NoError(t, os.WriteFile(first, []byte(broken), 0o600))
	require.NoError(t, os.Chtimes(first, info.ModTime(), info.ModTime()))

	store := listingStore(t, root, index)
	require.NoError(t, store.LoadTemplatesOnlyMetadata(), "a listing does not fail on a template it answers from the index")
	require.ElementsMatch(t, []string{"listing-first", "listing-second"}, listedIDs(store),
		"a template the index describes as it is now lists without being parsed")

	// a template whose file changed since the index was written is still read
	// and parsed, so the index never hides a change
	require.NoError(t, os.WriteFile(first, []byte(listingTemplateSource("listing-first", "Listing First")+"\n# edited\n"), 0o600))
	store = listingStore(t, root, index)
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-first", "listing-second"}, listedIDs(store),
		"a template whose file changed is parsed again")
}

// A -jsonl listing serializes the whole info block, and the index only holds
// the fields a plain listing prints, so that listing parses the template and
// carries the rest.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestJSONLListingParsesTheTemplate(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first.yaml")
	require.NoError(t, os.WriteFile(first, []byte(listingTemplateSource("listing-first", "Listing First")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")

	// the plain listing writes the index
	require.NoError(t, listingStore(t, root, index).LoadTemplatesOnlyMetadata())

	// the jsonl listing must still carry what the index does not hold
	options := testutils.DefaultOptions.Copy()
	options.TemplateList = true
	options.JSONL = true
	store, err := New(&Config{
		Catalog:         disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: templates.NewParser()},
		Logger:          options.Logger,
		MetadataIndex:   index,
	})
	require.NoError(t, err, "could not create loader")
	store.finalTemplates = []string{root}

	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Len(t, store.Templates(), 1)
	require.Equal(t, "Listing template description", store.Templates()[0].Info.Description,
		"a jsonl listing carries the fields the index does not hold")
}
