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
	// strict records that the parse rejected unknown fields, so the entry
	// answers a strict caller as well as a lax one.
	strict bool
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

// Store stores a template with data and error. The caller hands over an
// already-parsed template, so the entry answers a strict parser too.
func (t *Cache) Store(id string, tpl *Template, raw []byte, err error) {
	t.StoreParsed(id, tpl, raw, err, true)
}

// StoreParsed stores a template along with the strictness its parse was
// validated with. Engines can share one parsed cache, and a parse that accepted
// unknown fields must not answer an engine that would reject them.
func (t *Cache) StoreParsed(id string, tpl *Template, raw []byte, err error, strict bool) {
	entry := parsedTemplate{
		template: tpl,
		err:      err,
		raw:      conversion.String(raw),
		filePath: id,
		strict:   strict,
	}

	entry.setModTime(id)
	_ = t.items.Set(id, entry)
}

// StoreWithoutRawParsed stores a template without raw data for memory
// efficiency, along with the strictness its parse was validated with.
func (t *Cache) StoreWithoutRawParsed(id string, tpl *Template, err error, strict bool) {
	entry := parsedTemplate{
		template: tpl,
		err:      err,
		raw:      "",
		filePath: id,
		strict:   strict,
	}

	entry.setModTime(id)
	_ = t.items.Set(id, entry)
}

// HasParsed returns a cached template only when its parse satisfies the
// caller's strictness. A strict parse also answers a lax caller; a lax parse
// does not answer a strict one.
func (t *Cache) HasParsed(template string, strict bool) (*Template, []byte, error) {
	value, ok := t.items.Get(template)
	if !ok {
		return nil, nil, nil
	}

	if strict && !value.strict {
		return nil, nil, nil
	}

	if !value.isValid(template) {
		t.items.Delete(template)

		return nil, nil, nil
	}

	return value.template, conversion.Bytes(value.raw), value.err
}

// StoreWithoutRaw stores a template without raw data for memory efficiency.
// The caller hands over an already-parsed template, so the entry answers a
// strict parser too.
func (t *Cache) StoreWithoutRaw(id string, tpl *Template, err error) {
	t.StoreWithoutRawParsed(id, tpl, err, true)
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
