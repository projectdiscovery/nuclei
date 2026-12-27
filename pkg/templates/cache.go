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
	items    *mapsutil.SyncLockMap[string, parsedTemplate]
	laxItems *mapsutil.SyncLockMap[string, parsedTemplate]
	loads    singleflight.Group
}

// New returns a new templates cache
func NewCache() *Cache {
	return &Cache{
		items:    mapsutil.NewSyncLockMap[string, parsedTemplate](),
		laxItems: mapsutil.NewSyncLockMap[string, parsedTemplate](),
	}
}

type parsedTemplate struct {
	template *Template
	raw      string
	err      error
	filePath string
	modTime  time.Time
	// unsettled marks an entry whose source carries an include directive: it is
	// kept so that a listing of the templates finds it, but it is never served to
	// a parse, which has to expand the directive again.
	unsettled bool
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

func lookupValid(store *mapsutil.SyncLockMap[string, parsedTemplate], template string) (*Template, []byte, error, bool) {
	if store == nil {
		return nil, nil, nil, false
	}
	value, ok := store.Get(template)
	if !ok {
		return nil, nil, nil, false
	}

	if !value.isValid(template) {
		store.Delete(template)
		return nil, nil, nil, false
	}

	return value.template, conversion.Bytes(value.raw), value.err, true
}

// Has returns true if the cache has a template. The template
// is returned along with any errors if found.
func (t *Cache) Has(template string) (*Template, []byte, error) {
	if tpl, raw, err, ok := lookupValid(t.items, template); ok {
		return tpl, raw, err
	}
	if tpl, raw, err, ok := lookupValid(t.laxItems, template); ok {
		return tpl, raw, err
	}
	return nil, nil, nil
}

// Store stores a template with data and error
func (t *Cache) Store(id string, tpl *Template, raw []byte, err error) {
	t.storeIn(t.items, id, tpl, raw, err)
}

// StoreWithoutRaw stores a template without raw data for memory efficiency
func (t *Cache) StoreWithoutRaw(id string, tpl *Template, err error) {
	t.storeIn(t.items, id, tpl, nil, err)
}

// StoreForSyntax stores a template with the parser strictness it was parsed
// under, so strict and lax entries do not evict each other or leak across
// strictness boundaries.
func (t *Cache) StoreForSyntax(id string, tpl *Template, raw []byte, err error, noStrictSyntax bool) {
	if noStrictSyntax {
		t.storeIn(t.laxItems, id, tpl, raw, err)
		return
	}
	t.storeIn(t.items, id, tpl, raw, err)
}

func (t *Cache) storeIn(store *mapsutil.SyncLockMap[string, parsedTemplate], id string, tpl *Template, raw []byte, err error) {
	t.storeEntryIn(store, id, tpl, raw, err, false)
}

// StoreUnsettledForSyntax stores a template whose source carries an include
// directive: a listing finds it, and a parse does not, so the directive is
// expanded again on the next parse.
func (t *Cache) StoreUnsettledForSyntax(id string, tpl *Template, raw []byte, err error, noStrictSyntax bool) {
	if noStrictSyntax {
		t.storeEntryIn(t.laxItems, id, tpl, raw, err, true)
		return
	}
	t.storeEntryIn(t.items, id, tpl, raw, err, true)
}

func (t *Cache) storeEntryIn(store *mapsutil.SyncLockMap[string, parsedTemplate], id string, tpl *Template, raw []byte, err error, unsettled bool) {
	entry := parsedTemplate{
		template:  tpl,
		err:       err,
		raw:       conversion.String(raw),
		filePath:  id,
		unsettled: unsettled,
	}

	entry.setModTime(id)
	_ = store.Set(id, entry)
}

// HasForSyntax returns a cached template compatible with the requested
// strictness. A strict (or unrecorded legacy) entry satisfies both strict and
// lax lookups; a lax entry only satisfies lax lookups.
func (t *Cache) HasForSyntax(template string, noStrictSyntax bool) (*Template, []byte, error) {
	if noStrictSyntax {
		if tpl, raw, err, ok := lookupSettled(t.laxItems, template); ok {
			return tpl, raw, err
		}
		if tpl, raw, err, ok := lookupSettled(t.items, template); ok {
			return tpl, raw, err
		}
		return nil, nil, nil
	}

	if tpl, raw, err, ok := lookupSettled(t.items, template); ok {
		return tpl, raw, err
	}
	return nil, nil, nil
}

// lookupSettled is lookupValid for a caller that has to parse the template: an
// unsettled entry is reported as absent, so the caller parses the source again.
func lookupSettled(store *mapsutil.SyncLockMap[string, parsedTemplate], template string) (*Template, []byte, error, bool) {
	if store == nil {
		return nil, nil, nil, false
	}
	value, ok := store.Get(template)
	if !ok || value.unsettled {
		return nil, nil, nil, false
	}
	return lookupValid(store, template)
}

// Get returns only the template without raw bytes
func (t *Cache) Get(id string) (*Template, error) {
	if value, ok := t.items.Get(id); ok {
		return value.template, value.err
	}
	if value, ok := t.laxItems.Get(id); ok {
		return value.template, value.err
	}
	return nil, nil
}

func (t *Cache) count() int {
	seen := make(map[string]struct{})
	_ = t.items.Iterate(func(k string, _ parsedTemplate) error {
		seen[k] = struct{}{}
		return nil
	})
	_ = t.laxItems.Iterate(func(k string, _ parsedTemplate) error {
		seen[k] = struct{}{}
		return nil
	})
	return len(seen)
}

// Purge the cache
func (t *Cache) Purge() {
	t.items.Clear()
	t.laxItems.Clear()
}
