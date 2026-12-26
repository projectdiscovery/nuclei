package output

import (
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// templatePathResolutions counts the filesystem resolutions a scan actually
// performed, for tests. It is only incremented on a miss, so a test can tell a
// writer that resolved a template once from one that resolved it per result.
var templatePathResolutions atomic.Int64

// maxTemplatePathEntries bounds the per-writer template path cache. A scan
// runs a bounded number of templates, so the map normally holds one entry per
// template in the run; the bound only exists so a caller that writes events
// with a synthetic, ever-changing template path cannot grow it without end.
const maxTemplatePathEntries = 8192

// templateLocation is what a result reports for a template file: the path
// relative to the templates directory and the repository URL of the template.
// The template id and verifier are kept with it because the URL is built from
// them, and a hit is only a hit for the same template.
type templateLocation struct {
	path     string
	url      string
	id       string
	verifier string
}

// templatePathCache resolves the location a result reports for its template
// once per template instead of once per result.
//
// utils.TemplatePathURL answers "is this file inside the templates directory,
// and if so where" by canonicalizing the template path and the directory with
// EvalSymlinks, which is one Lstat per path component, on every call. A scan
// writes a result for every match, so a template that matched a thousand times
// walked its own directory a thousand times to report the same answer. The
// answer only changes when the templates directory itself changes, so it is
// resolved once per path and remembered here, on the writer, for the life of
// the scan.
type templatePathCache struct {
	mu      sync.Mutex
	dir     string
	entries map[string]templateLocation
}

// lookup returns the remembered location of a template path. The second
// return value is false when the path has not been resolved yet, or when the
// templates directory changed since it was, in which case the entries are
// dropped: the same file reports a different relative path under a different
// directory, and a stale answer would be wrong.
func (c *templatePathCache) lookup(fullPath string) (templateLocation, bool) {
	dir := config.DefaultConfig.TemplatesDirectory

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.dir != dir {
		c.dir = dir
		c.entries = nil
		return templateLocation{}, false
	}
	if c.entries == nil {
		return templateLocation{}, false
	}
	location, ok := c.entries[fullPath]
	return location, ok
}

// store remembers the location resolved for a template path.
func (c *templatePathCache) store(fullPath string, location templateLocation) {
	dir := config.DefaultConfig.TemplatesDirectory

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.dir != dir || c.entries == nil {
		c.dir = dir
		c.entries = make(map[string]templateLocation, 16)
	}
	if len(c.entries) >= maxTemplatePathEntries {
		if _, ok := c.entries[fullPath]; !ok {
			for entry := range c.entries {
				delete(c.entries, entry)
				break
			}
		}
	}
	c.entries[fullPath] = location
}

// size reports how many template paths are remembered, for tests.
func (c *templatePathCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// templatePathURL is utils.TemplatePathURL with the filesystem walk done once
// per template path. It returns what utils.TemplatePathURL returns for the
// same arguments: the path relative to the templates directory, empty when the
// template is not inside it, and the repository URL of the template, set only
// for templates that carry the projectdiscovery verifier.
func (w *StandardWriter) templatePathURL(fullPath, templateID, templateVerifier string) (string, string) {
	if location, ok := w.templatePaths.lookup(fullPath); ok && location.id == templateID && location.verifier == templateVerifier {
		return location.path, location.url
	}

	templatePathResolutions.Add(1)
	path, url := utils.TemplatePathURL(fullPath, templateID, templateVerifier)
	w.templatePaths.store(fullPath, templateLocation{path: path, url: url, id: templateID, verifier: templateVerifier})
	return path, url
}
