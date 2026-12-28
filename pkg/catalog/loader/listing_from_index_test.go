package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	metadataindex "github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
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
	secondStore := listingStore(t, root, index)
	require.NoError(t, secondStore.LoadTemplatesOnlyMetadata())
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
	// and parsed, so the index never hides a change. The edited file carries a
	// new id, so this passes only when it is parsed again.
	require.NoError(t, os.WriteFile(first, []byte(listingTemplateSource("listing-first-edited", "Listing First")), 0o600))
	store = listingStore(t, root, index)
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-first-edited", "listing-second"}, listedIDs(store),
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

// includeExpansionFixture writes a template whose info comes from a
// same-directory include, and returns the include path and a factory for a
// listing store whose parser expands includes.
func includeExpansionFixture(t *testing.T) (string, func() *Store) {
	t.Helper()

	root := t.TempDir()
	include := filepath.Join(root, "info.yaml")
	parent := filepath.Join(root, "parent.yaml")
	require.NoError(t, os.WriteFile(include, []byte("name: Parent From Include\nauthor: pdteam\nseverity: info\ntags: listing\n"), 0o600))
	require.NoError(t, os.WriteFile(parent, []byte("id: listing-parent\n\ninfo:\n  # !include:info.yaml\n\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: word\n        words:\n          - \"listing\"\n"), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	oldStrict := yamlutil.StrictSyntax
	yamlutil.StrictSyntax = false
	t.Cleanup(func() { yamlutil.StrictSyntax = oldStrict })

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")

	return include, func() *Store {
		options := testutils.DefaultOptions.Copy()
		options.TemplateList = true
		options.NoStrictSyntax = true
		parser := templates.NewParser()
		parser.NoStrictSyntax = true

		store, err := New(&Config{
			Catalog:         disk.NewCatalog(""),
			ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: parser},
			Logger:          &gologger.Logger{},
			MetadataIndex:   index,
		})
		require.NoError(t, err, "could not create loader")
		store.finalTemplates = []string{root}
		return store
	}
}

// A template parsed with include expansion takes part of its info from a file
// the index does not describe, so it is parsed on every listing: changing the
// included file alone must not leave the parent listed with stale metadata.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestListingParsesTemplatesThatExpandIncludes(t *testing.T) {
	include, laxStore := includeExpansionFixture(t)

	// the first listing writes the index for the parent file
	first := laxStore()
	require.NoError(t, first.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-parent"}, listedIDs(first))

	// the included file alone changes: the parent keeps its size and
	// modification time, so its index entry still describes it
	require.NoError(t, os.WriteFile(include, []byte("name: [unclosed\n"), 0o600))

	store := laxStore()
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Empty(t, listedIDs(store),
		"a template whose include no longer parses is not listed from stale metadata")
}

// The tag listing answers from the index as well, and the same rule applies: the
// tags of a parent whose include stopped parsing are not counted from the entry
// the index still holds for the parent file.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestTemplateTagsParseTemplatesThatExpandIncludes(t *testing.T) {
	include, laxStore := includeExpansionFixture(t)

	tags, err := laxStore().LoadTemplateTags()
	require.NoError(t, err, "could not load template tags")
	require.Equal(t, 1, tags["listing"], "the tag of the parent template is counted")

	// the included file alone changes, as above
	require.NoError(t, os.WriteFile(include, []byte("name: [unclosed\n"), 0o600))

	tags, err = laxStore().LoadTemplateTags()
	require.NoError(t, err, "could not load template tags")
	require.Zero(t, tags["listing"],
		"the tags of a template whose include no longer parses are not counted from stale metadata")
}

// listingStoreWithTags is listingStore with tag filters, so a test can list only
// the templates a tag selects.
func listingStoreWithTags(t *testing.T, root string, index *metadataindex.Index, tags []string) *Store {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.TemplateList = true

	store, err := New(&Config{
		Catalog:         disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: templates.NewParser()},
		Logger:          options.Logger,
		MetadataIndex:   index,
		Tags:            tags,
	})
	require.NoError(t, err, "could not create loader")

	store.finalTemplates = []string{root}

	return store
}

// listingStoreWithTagsJSONL is listingStoreWithTags for a -jsonl listing, which
// serializes the whole info block and so parses the template instead of
// answering from the index.
func listingStoreWithTagsJSONL(t *testing.T, root string, index *metadataindex.Index, tags []string) *Store {
	t.Helper()

	store := listingStoreWithTags(t, root, index, tags)
	store.config.ExecutorOptions.Options.JSONL = true

	return store
}

// A template whose parse expanded an include takes part of its info from a file
// the index does not describe, so no entry is recorded for it: a listing parses
// it rather than answering from an entry that cannot see the included file.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestIncludeExpansionIsNotCachedAsValidated(t *testing.T) {
	root := t.TempDir()
	include := filepath.Join(root, "info.yaml")
	parent := filepath.Join(root, "parent.yaml")
	require.NoError(t, os.WriteFile(include, []byte("name: Parent From Include\nauthor: pdteam\nseverity: info\ntags: listing\n"), 0o600))
	require.NoError(t, os.WriteFile(parent, []byte("id: listing-parent\n\ninfo:\n  # !include:info.yaml\n\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: word\n        words:\n          - \"listing\"\n"), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	oldStrict := yamlutil.StrictSyntax
	yamlutil.StrictSyntax = false
	t.Cleanup(func() { yamlutil.StrictSyntax = oldStrict })

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")

	options := testutils.DefaultOptions.Copy()
	options.TemplateList = true
	store, err := New(&Config{
		Catalog:         disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: templates.NewParser()},
		Logger:          &gologger.Logger{},
		MetadataIndex:   index,
	})
	require.NoError(t, err, "could not create loader")
	store.finalTemplates = []string{root}

	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-parent"}, listedIDs(store))

	_, found := index.Get(parent)
	require.False(t, found,
		"the listing records no entry for a template whose parse expanded an include: the entry describes neither the included file nor the text that was parsed")
}

// An entry that does not describe the file the parser reads now must not decide
// a listing filter: the tags it holds can be stale, so the template is parsed and
// filtered on what the file says.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestListingFiltersOnTheParsedTemplateWhenTheEntryIsStale(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tagged.yaml")
	require.NoError(t, os.WriteFile(path, []byte(listingTemplateSource("listing-tagged", "Listing Tagged")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	info, err := os.Stat(path)
	require.NoError(t, err, "could not stat the template")

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")
	// an entry written under a lax parser, carrying the tag the file used to
	// have: it describes the file's path, size and modification time, but not the
	// parse a strict listing makes of it
	index.Set(path, &metadataindex.Metadata{
		ID:         "listing-tagged",
		FilePath:   path,
		Name:       "Listing Tagged",
		Authors:    []string{"pdteam"},
		Tags:       []string{"stale-tag"},
		Severity:   "info",
		Validation: metadataindex.ValidationLax,
		ModTime:    info.ModTime(),
		Size:       info.Size(),
	})

	store := listingStoreWithTags(t, root, index, []string{"listing"})
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-tagged"}, listedIDs(store),
		"the template is filtered on the tags it carries now, not the stale ones")

	store = listingStoreWithTags(t, root, index, []string{"stale-tag"})
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Empty(t, listedIDs(store),
		"a tag the file no longer carries does not list it")
}

// A reread that fails leaves it unknown whether the parse expanded an include,
// and an open question is not a validation: the entry is not reusable.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestUnreadableTemplateIsNotCachedAsValidated(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "unreadable.yaml")
	require.NoError(t, os.WriteFile(path, []byte(listingTemplateSource("listing-unreadable", "Listing Unreadable")), 0o600))

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")

	store := listingStore(t, root, index)
	require.NoError(t, os.Chmod(path, 0o000))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	// Windows does not make a file unreadable through its permissions, and a test
	// running as root can read it anyway: the case cannot be set up there.
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("this platform still reads a file with no permissions")
	}

	metadata := store.cacheValidatedMetadata(path, &templates.Template{ID: "listing-unreadable"}, nil, stampTemplateFile(path))
	require.Equal(t, metadataindex.ValidationUnknown, metadata.Validation,
		"a file that cannot be reread is not evidence that the parse read it whole")
}

// The scan path applies its tag filters to the entry as well, and there the same
// rule holds: an entry that does not describe the file cannot drop the template
// before it is parsed.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestScanFiltersOnTheParsedTemplateWhenTheEntryIsStale(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tagged.yaml")
	require.NoError(t, os.WriteFile(path, []byte(listingTemplateSource("listing-scan-tagged", "Listing Scan Tagged")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	info, err := os.Stat(path)
	require.NoError(t, err, "could not stat the template")

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")
	index.Set(path, &metadataindex.Metadata{
		ID:         "listing-scan-tagged",
		FilePath:   path,
		Name:       "Listing Scan Tagged",
		Authors:    []string{"pdteam"},
		Tags:       []string{"stale-tag"},
		Severity:   "info",
		Validation: metadataindex.ValidationUnknown,
		ModTime:    info.ModTime(),
		Size:       info.Size(),
	})

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "loader-scan-stale-entry"
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	parser := templates.NewParser()
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	store, err := New(&Config{
		Catalog:         catalog,
		ExecutorOptions: executerOpts,
		Logger:          options.Logger,
		MetadataIndex:   index,
		Tags:            []string{"listing"},
	})
	require.NoError(t, err, "could not create loader")

	loaded, err := store.LoadTemplatesWithTags([]string{path}, nil)
	require.NoError(t, err, "could not load templates")
	require.Len(t, loaded, 1, "a tag the entry does not describe must not drop the template from a scan")
}

// laxListingStore returns a store that lists templates with -no-strict-syntax,
// so its index entries are validated under the lax policy.
func laxListingStore(t *testing.T, root string, index *metadataindex.Index) *Store {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.TemplateList = true
	options.NoStrictSyntax = true

	parser := templates.NewParser()
	parser.NoStrictSyntax = true

	store, err := New(&Config{
		Catalog:         disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{Options: options, Parser: parser},
		Logger:          options.Logger,
		MetadataIndex:   index,
	})
	require.NoError(t, err, "could not create loader")

	store.finalTemplates = []string{root}

	return store
}

// A lax parser's index is used for a listing: -no-strict-syntax must not turn
// the index off, so a template the index describes as it is now is listed
// without being parsed.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestLaxListingAnswersFromTheIndex(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "lax.yaml")
	source := listingTemplateSource("lax-first", "Lax First")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")
	require.NoError(t, laxListingStore(t, root, index).LoadTemplatesOnlyMetadata())

	// rewrite the file with content of the same length that does not parse, and
	// put its modification time back, so the entry still describes the file
	info, err := os.Stat(path)
	require.NoError(t, err, "could not stat the template")
	broken := "id: [lax-first" + strings.Repeat(" ", len(source)-len("id: [lax-first"))
	require.Len(t, broken, len(source), "the rewrite keeps the size the index recorded")
	require.NoError(t, os.WriteFile(path, []byte(broken), 0o600))
	require.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))

	store := laxListingStore(t, root, index)
	require.NoError(t, store.LoadTemplatesOnlyMetadata(), "a lax listing must not parse a template the index describes")
	require.Equal(t, []string{"lax-first"}, listedIDs(store))
}

// A listing that parses every template does not write the entries the index
// already holds back into it. The index writes its cache file only when an
// entry changed, so the file's modification time says whether anything was
// recorded again.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestParsingListingLeavesTheIndexClean(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first.yaml")
	require.NoError(t, os.WriteFile(path, []byte(listingTemplateSource("clean-first", "Clean First")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	indexDir := t.TempDir()
	index, err := metadataindex.NewIndex(indexDir)
	require.NoError(t, err, "could not create metadata index")
	require.NoError(t, listingStore(t, root, index).LoadTemplatesOnlyMetadata())
	require.NoError(t, index.Save(), "the listing recorded the template")

	cacheFile := filepath.Join(indexDir, metadataindex.IndexFileName)
	before, err := os.Stat(cacheFile)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)

	// a -jsonl listing parses the template, and its entry is already recorded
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
	require.NoError(t, index.Save())

	after, err := os.Stat(cacheFile)
	require.NoError(t, err)
	require.True(t, after.ModTime().Equal(before.ModTime()), "a parsing listing recorded an entry the index already held")
}

// A -jsonl listing parses the template even when the index has an entry for it,
// and the filter has to be applied to what the parse read: the entry describes
// the file, but only the parse says what the file holds now.
//
//nolint:paralleltest // the templates directory of the default config is shared
func TestListingFiltersOnTheParsedTemplateAfterACacheHit(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tagged.yaml")
	require.NoError(t, os.WriteFile(path, []byte(listingTemplateSource("listing-tagged", "Listing Tagged")), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	info, err := os.Stat(path)
	require.NoError(t, err, "could not stat the template")

	index, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err, "could not create metadata index")
	// an entry a strict parser wrote, so the listing takes it as the cache hit
	// and still parses, carrying a tag the file no longer has
	index.Set(path, &metadataindex.Metadata{
		ID:         "listing-tagged",
		FilePath:   path,
		Name:       "Listing Tagged",
		Authors:    []string{"pdteam"},
		// both tags, so the entry passes either filter and the parse decides
		Tags:       []string{"listing", "stale-tag"},
		Severity:   "info",
		Validation: metadataindex.ValidationStrict,
		ModTime:    info.ModTime(),
		Size:       info.Size(),
	})

	store := listingStoreWithTagsJSONL(t, root, index, []string{"listing"})
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.ElementsMatch(t, []string{"listing-tagged"}, listedIDs(store),
		"the listing is filtered on the tags the parse read")

	store = listingStoreWithTagsJSONL(t, root, index, []string{"stale-tag"})
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Empty(t, listedIDs(store),
		"the entry's stale tag does not list a template whose parse does not carry it")
}
