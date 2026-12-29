package templates

import (
	"crypto/sha256"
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
	size     int64
	// digest is the content the entry was built from. A compiled entry keeps no
	// raw bytes, so it stores the digest of the source it was compiled from.
	digest [sha256.Size]byte
	// unsettled marks an entry whose source carries an include directive: it is
	// kept so that a listing of the templates finds it, but it is never served to
	// a parse, which has to expand the directive again.
	unsettled bool
}

// setStat records the size and modification time of the file if it exists.
func (p *parsedTemplate) setStat(id string) {
	if stat, err := os.Stat(id); err == nil {
		p.modTime = stat.ModTime()
		p.size = stat.Size()
	}
}

// isValid checks if the cached template is still valid based on the file's
// size and modification time, the same stat data the metadata index compares.
// A rewrite that keeps both is still caught for a parsed entry, which is
// checked against the bytes that were parsed.
func (p *parsedTemplate) isValid(templatePath string) bool {
	if p.modTime.IsZero() {
		return true
	}

	stat, err := os.Stat(templatePath)
	if err != nil {
		return false
	}

	return stat.ModTime().Equal(p.modTime) && stat.Size() == p.size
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

// StoreCompiled stores a compiled template without raw data, with the digest of
// the content it was compiled from. A compiled entry is served only while the
// file still holds that content.
func (t *Cache) StoreCompiled(id string, tpl *Template, digest [sha256.Size]byte, err error) {
	// Published once, with its digest: a reader that sees the entry must never
	// see it without the digest it was built from, or it would skip the content
	// check for the window between the two writes.
	entry := newParsedTemplate(id, tpl, nil, err, false)
	entry.digest = digest
	_ = t.items.Set(id, entry)
}

// Digest returns the content digest recorded with an entry.
func (t *Cache) Digest(id string) ([sha256.Size]byte, bool) {
	value, ok := t.items.Get(id)
	if !ok || value.digest == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, false
	}

	return value.digest, true
}

// Delete drops an entry from both stores, for content that no longer matches
// the file it is keyed by. Without it the stat-based lookups keep serving a
// parse of the bytes that are gone.
func (t *Cache) Delete(id string) {
	t.items.Delete(id)
	t.laxItems.Delete(id)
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
	_ = store.Set(id, newParsedTemplate(id, tpl, raw, err, false))
}

// StoreUnsettledForSyntax stores a template whose source carries an include
// directive: a listing finds it, and a parse does not, so the directive is
// expanded again on the next parse.
func (t *Cache) StoreUnsettledForSyntax(id string, tpl *Template, raw []byte, err error, noStrictSyntax bool) {
	if noStrictSyntax {
		_ = t.laxItems.Set(id, newParsedTemplate(id, tpl, raw, err, true))
		return
	}
	_ = t.items.Set(id, newParsedTemplate(id, tpl, raw, err, true))
}

// newParsedTemplate builds a cache entry with the file's current stat data, so a
// caller can publish it in one write.
func newParsedTemplate(id string, tpl *Template, raw []byte, err error, unsettled bool) parsedTemplate {
	entry := parsedTemplate{
		template:  tpl,
		err:       err,
		raw:       conversion.String(raw),
		filePath:  id,
		unsettled: unsettled,
	}

	entry.setStat(id)

	return entry
}

// HasWithDigest returns a compiled entry and the digest it was built from in one
// lookup, so a concurrent replacement cannot pair one entry's template with
// another's digest.
func (t *Cache) HasWithDigest(id string) (*Template, [sha256.Size]byte, bool) {
	for _, store := range []*mapsutil.SyncLockMap[string, parsedTemplate]{t.items, t.laxItems} {
		if store == nil {
			continue
		}
		value, ok := store.Get(id)
		if !ok {
			continue
		}
		if !value.isValid(id) {
			store.Delete(id)

			continue
		}

		return value.template, value.digest, true
	}

	return nil, [sha256.Size]byte{}, false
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
	if value, ok := store.Get(template); ok && value.unsettled {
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
