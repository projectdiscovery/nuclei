package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// newCacheStore builds a store whose parse cache is the one behind parser, the
// way New wires a store from its executor options.
func newCacheStore(parser *templates.Parser) (*Store, *templates.Cache) {
	cache := parser.Cache()

	return &Store{
		config: &Config{
			ExecutorOptions: &protocols.ExecutorOptions{Parser: parser},
		},
		parserCacheOnce: func() *templates.Cache { return cache },
	}, cache
}

// TestCachedOrRemoteTemplateSkipsUnsettledEntry pins that the loader does not
// take a template from the parse cache that the parser stored only so a
// listing can find it. Such an entry carries an include directive that has to
// be expanded before the template is compiled; a scan that takes it from here
// runs the template without the requests the directive names.
func TestCachedOrRemoteTemplateSkipsUnsettledEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "with-include.yaml")
	data := []byte("id: with-include\n")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("could not write the template: %v", err)
	}

	parser := templates.NewParser()
	store, cache := newCacheStore(parser)
	cache.StoreUnsettledForSyntax(path, &templates.Template{ID: "with-include"}, data, nil, false)

	if got := store.cachedOrRemoteTemplate(path, cache); got != nil {
		t.Fatalf("the loader took an entry stored as unsettled: it compiles template %q without the content its include directive names", got.ID)
	}
}

// TestCachedOrRemoteTemplateKeepsSyntaxBoundary pins that a strict run does not
// take a template that was parsed under lax syntax. The strict reader refuses
// the template, so a run that accepts it here validates and runs something its
// own reader rejects.
func TestCachedOrRemoteTemplateKeepsSyntaxBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lax.yaml")
	data := []byte("id: lax\n")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("could not write the template: %v", err)
	}

	parser := templates.NewParser()
	parser.NoStrictSyntax = false
	store, cache := newCacheStore(parser)
	// The template was parsed by an engine running with lax syntax.
	cache.StoreForSyntax(path, &templates.Template{ID: "lax"}, data, nil, true)

	if got := store.cachedOrRemoteTemplate(path, cache); got != nil {
		t.Fatalf("a strict run took template %q from the cache entry a lax run stored: the strict reader refuses that template", got.ID)
	}
}
