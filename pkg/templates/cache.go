package templates

import (
	"os"
	"time"

	"github.com/projectdiscovery/utils/conversion"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"golang.org/x/sync/singleflight"
)

// Templates is a cache for caching and storing templates for reuse.
type Cache struct {
	items *mapsutil.SyncLockMap[string, parsedTemplate]
	loads singleflight.Group
}

// New returns a new templates cache
func NewCache() *Cache {
	return &Cache{
		items: mapsutil.NewSyncLockMap[string, parsedTemplate](),
	}
}

type parsedTemplate struct {
	template *Template
	raw      string
	err      error
	filePath string
	modTime  time.Time
	// noStrictSyntax records the parser strictness the template was parsed
	// with. The parsed form depends on it: a lax parse accepts fields a strict
	// parse rejects, so a strict parser must not reuse a lax entry.
	noStrictSyntax bool
	// syntaxRecorded is false for entries stored through Store or
	// StoreWithoutRaw, which carry no strictness and stay reusable by any
	// parser (callers that hand-build cache entries).
	syntaxRecorded bool
}

// setModTime sets the modification time of the file if it exists.
func (p *parsedTemplate) setModTime(id string) {
	if stat, err := os.Stat(id); err == nil {
		p.modTime = stat.ModTime()
	}
}

// isValid checks if the cached template is still valid based on the file's
// modification time.
func (p *parsedTemplate) isValid(templatePath string) bool {
	if p.modTime.IsZero() {
		return true
	}

	stat, err := os.Stat(templatePath)
	if err != nil {
		return false
	}

	return stat.ModTime().Equal(p.modTime)
}

// Has returns true if the cache has a template. The template
// is returned along with any errors if found.
func (t *Cache) Has(template string) (*Template, []byte, error) {
	value, ok := t.items.Get(template)
	if !ok {
		return nil, nil, nil
	}

	if !value.isValid(template) {
		t.items.Delete(template)

		return nil, nil, nil
	}

	return value.template, conversion.Bytes(value.raw), value.err
}

// Store stores a template with data and error
func (t *Cache) Store(id string, tpl *Template, raw []byte, err error) {
	t.store(id, tpl, raw, err, false, false)
}

// StoreWithoutRaw stores a template without raw data for memory efficiency
func (t *Cache) StoreWithoutRaw(id string, tpl *Template, err error) {
	t.store(id, tpl, nil, err, false, false)
}

// StoreForSyntax stores a template with the parser strictness it was parsed
// under, so a parser with a different NoStrictSyntax setting does not reuse it.
func (t *Cache) StoreForSyntax(id string, tpl *Template, raw []byte, err error, noStrictSyntax bool) {
	t.store(id, tpl, raw, err, noStrictSyntax, true)
}

func (t *Cache) store(id string, tpl *Template, raw []byte, err error, noStrictSyntax, syntaxRecorded bool) {
	entry := parsedTemplate{
		template:       tpl,
		err:            err,
		raw:            conversion.String(raw),
		filePath:       id,
		noStrictSyntax: noStrictSyntax,
		syntaxRecorded: syntaxRecorded,
	}

	entry.setModTime(id)
	_ = t.items.Set(id, entry)
}

// HasForSyntax returns the cached template only when it was parsed under the
// same strictness. A lax entry in a strict parser would accept fields (and
// duplicate keys) the parser is configured to reject, so it counts as a miss.
func (t *Cache) HasForSyntax(template string, noStrictSyntax bool) (*Template, []byte, error) {
	value, ok := t.items.Get(template)
	if !ok {
		return nil, nil, nil
	}

	if value.syntaxRecorded && value.noStrictSyntax != noStrictSyntax {
		return nil, nil, nil
	}

	if !value.isValid(template) {
		t.items.Delete(template)

		return nil, nil, nil
	}

	return value.template, conversion.Bytes(value.raw), value.err
}

// Get returns only the template without raw bytes
func (t *Cache) Get(id string) (*Template, error) {
	value, ok := t.items.Get(id)
	if !ok {
		return nil, nil
	}
	return value.template, value.err
}

// Purge the cache
func (t *Cache) Purge() {
	t.items.Clear()
}
