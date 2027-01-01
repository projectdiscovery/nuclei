// Package baseline implements per-host catch-all detection used to lower the
// confidence of likely false-positive matches.
//
// Many hosts answer every request with the same "catch-all" page (custom 404s,
// SPA shells, WAF interstitials, login walls). Templates whose matchers fire on
// such a page produce false positives. The approach here follows the black-box
// scanner literature (x8, Metasploit Differential, ReScan): learn the host's
// response to a request that almost certainly does not exist, then check whether
// a template's matchers ALSO fire on that baseline. Unlike body-diffing schemes,
// replaying the operators is binary and robust: if a matcher matches a known
// non-existent path, the detection is not specific to the real target.
package baseline

import "sync"

// maxHosts bounds the number of cached baselines to keep memory predictable on
// very large scans; beyond it, baselines are still fetched but not retained.
const maxHosts = 10000

// BaselineMatchedKey marks an event whose match also fired against the host's
// catch-all baseline, signalling the scorer to lower confidence.
const BaselineMatchedKey = "baseline_matched"

// Map is a learned baseline: the DSL field map produced from the control
// response, suitable for replaying a template's compiled operators against.
type Map = map[string]interface{}

// Cache learns and stores a per-host catch-all baseline so it can be replayed
// against every template without re-fetching. Concurrent callers share one
// fetch per host. A successful baseline is kept, while a failed fetch is not
// retained and is retried on a later call.
type Cache struct {
	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	once sync.Once
	data Map
	ok   bool
}

// New returns an empty baseline cache.
func New() *Cache {
	return &Cache{entries: make(map[string]*entry)}
}

// GetOrFetch returns the baseline for host. Concurrent callers share one call
// to fetch, which should return the DSL map of the control response. A
// successful result is kept. A nil map or error reports no usable baseline and
// is not kept, so a later call fetches again. The second return value reports
// whether a usable baseline is available.
func (c *Cache) GetOrFetch(host string, fetch func() (Map, error)) (Map, bool) {
	if c == nil || host == "" {
		return nil, false
	}

	c.mu.Lock()
	e, found := c.entries[host]
	if !found {
		// Don't grow the cache without bound. Over the cap we fetch directly so
		// detection still works, we just don't retain the baseline.
		if len(c.entries) >= maxHosts {
			c.mu.Unlock()
			data, err := fetch()
			return data, err == nil && data != nil
		}
		e = &entry{}
		c.entries[host] = e
	}
	c.mu.Unlock()

	e.once.Do(func() {
		data, err := fetch()
		if err == nil && data != nil {
			e.data = data
			e.ok = true
		}
	})
	if !e.ok {
		// A failed fetch is not cached, so a later match can retry the host.
		c.mu.Lock()
		if c.entries[host] == e {
			delete(c.entries, host)
		}
		c.mu.Unlock()
	}
	return e.data, e.ok
}
