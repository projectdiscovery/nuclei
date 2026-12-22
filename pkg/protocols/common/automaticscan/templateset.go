package automaticscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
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
	// hits and misses are what the tests read to tell a reused set from a
	// loaded one.
	hits   int
	misses int
}

type templateSetEntry struct {
	fingerprint string
	templates   []*templates.Template
}

func newTemplateSetCache() *templateSetCache {
	return &templateSetCache{entries: make(map[string]*templateSetEntry)}
}

// lookup returns the templates stored for key when they were stored with the
// same fingerprint.
func (c *templateSetCache) lookup(key, fingerprint string) ([]*templates.Template, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.fingerprint != fingerprint {
		c.misses++
		return nil, false
	}
	c.hits++
	return entry.templates, true
}

func (c *templateSetCache) store(key, fingerprint string, loaded []*templates.Template) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = &templateSetEntry{fingerprint: fingerprint, templates: loaded}
}

func (c *templateSetCache) stats() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// templateSetKey names a tag set: order and duplicates do not make a new set.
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
	return strings.Join(unique, ",")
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
		fmt.Fprintf(digest, "%s\x00%d\x00%d\n", path, stat.Size(), stat.ModTime().UnixNano())
	}
	return hex.EncodeToString(digest.Sum(nil)), true
}
