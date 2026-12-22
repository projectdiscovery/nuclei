package automaticscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"golang.org/x/sync/singleflight"
)

// templateSetCache keeps the templates a tag set resolves to for the life of a
// service. -as loads and clusters the templates for a host's tags once per
// host, so without it a scan with N hosts parses the same set N times.
//
// The cache cannot outlive the service, so it cannot outlive a scan. An entry
// is reused only while the fingerprint it was stored with matches the catalog
// as it is now (see Service.templateSetFingerprint): a template that is added,
// removed or edited changes the fingerprint and the set is loaded again.
type templateSetCache struct {
	mu      sync.Mutex
	entries map[string]*templateSetEntry
	// ttl bounds how long an entry is used even when nothing on disk changed.
	// The store logs a template it could not compile and returns the rest with
	// no error, so a set can be partial, and a payload wordlist a template
	// reads is not a file the fingerprint sees; the lifetime is what lets a
	// later host try again.
	ttl time.Duration
	now func() time.Time
	// flights keeps the hosts that share a tag set from loading it at the same
	// time: the first one loads it and the rest wait for that result.
	flights singleflight.Group
	// hits, misses and loads are what the tests read to tell a reused set from
	// a loaded one.
	hits   int
	misses int
	loads  int
}

type templateSetEntry struct {
	fingerprint string
	templates   []*templates.Template
	loadedAt    time.Time
}

// templateSetTTL is how long a loaded set is reused without the catalog
// changing.
const templateSetTTL = 30 * time.Second

func newTemplateSetCache() *templateSetCache {
	return &templateSetCache{
		entries: make(map[string]*templateSetEntry),
		ttl:     templateSetTTL,
		now:     time.Now,
	}
}

// lookup returns the templates stored for key when they were stored with the
// same fingerprint.
func (c *templateSetCache) lookup(key, fingerprint string) ([]*templates.Template, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.fingerprint != fingerprint || c.expired(entry) {
		c.misses++
		return nil, false
	}
	c.hits++
	return entry.templates, true
}

// peek is lookup without counting the outcome, for the check a loading host
// makes after it waited for another one.
func (c *templateSetCache) peek(key, fingerprint string) ([]*templates.Template, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.fingerprint != fingerprint || c.expired(entry) {
		return nil, false
	}
	return entry.templates, true
}

func (c *templateSetCache) store(key, fingerprint string, loaded []*templates.Template) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = &templateSetEntry{fingerprint: fingerprint, templates: loaded, loadedAt: c.now()}
	c.loads++
}

// expired reports whether an entry has been used for its lifetime. The caller
// holds the lock.
func (c *templateSetCache) expired(entry *templateSetEntry) bool {
	return c.ttl > 0 && c.now().Sub(entry.loadedAt) >= c.ttl
}

func (c *templateSetCache) stats() (hits, misses, loads int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.loads
}

// templateSetKey names a tag set: order and duplicates do not make a new set.
// Each tag is written with its length, so a tag that contains the separator
// cannot make two different sets look like one.
func templateSetKey(tags []string) string {
	unique := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		unique = append(unique, tag)
	}
	sort.Strings(unique)
	var key strings.Builder
	for _, tag := range unique {
		key.WriteString(strconv.Itoa(len(tag)))
		key.WriteByte(':')
		key.WriteString(tag)
	}
	return key.String()
}

// templateSetFlightKey names the load of a tag set for the catalog it was
// fingerprinted from. A host that fingerprinted a changed catalog must not join
// a flight that read the old one.
func templateSetFlightKey(key, fingerprint string) string {
	return key + "\x00" + fingerprint
}

// templateSetFingerprint identifies the template files a load would read: the
// catalog's current path list for the service's template directories, and the
// size and modification time of each file. A path that appears or disappears
// changes it, and so does an edit to any file in it.
func (s *Service) templateSetFingerprint() (string, bool) {
	if s.opts == nil || s.opts.Catalog == nil || len(s.templateDirs) == 0 {
		return "", false
	}
	paths, errs := s.opts.Catalog.GetTemplatesPath(s.templateDirs)
	if len(errs) > 0 && len(paths) == 0 {
		return "", false
	}
	sort.Strings(paths)
	digest := sha256.New()
	for _, path := range paths {
		stat, err := os.Stat(path)
		if err != nil {
			// a file that cannot be read now is a change to the set
			return "", false
		}
		_, _ = fmt.Fprintf(digest, "%s\x00%d\x00%d\n", path, stat.Size(), stat.ModTime().UnixNano())
	}
	return hex.EncodeToString(digest.Sum(nil)), true
}
