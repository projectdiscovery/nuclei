package loader

import (
	"fmt"
	"sort"
)

// TemplateLoadFailure is a template the loader was asked to load and could not:
// a file that does not parse, a file that fails validation, or one that could
// not be read at all. A scan keeps going without it, so the failure has to be
// reported: "Templates loaded for current scan: 1" is the same line whether the
// run was given one template or two, and the user cannot tell the difference
// from the scan's own output.
type TemplateLoadFailure struct {
	// Path is the template the loader could not load.
	Path string
	// Cause is the reason, as the parser or the catalog reported it.
	Cause error
}

// Error renders the failure as "path: cause".
func (f TemplateLoadFailure) Error() string {
	if f.Cause == nil {
		return f.Path
	}
	return fmt.Sprintf("%s: %v", f.Path, f.Cause)
}

// Unwrap exposes the cause to errors.Is and errors.As.
func (f TemplateLoadFailure) Unwrap() error {
	return f.Cause
}

// LoadFailures returns the templates that could not be loaded, in path order so
// a run reports them the same way every time. The loader records one entry per
// path and cause, so a path that reaches the recording from both the parse and
// the load is still reported once.
func (store *Store) LoadFailures() []TemplateLoadFailure {
	if store == nil {
		return nil
	}
	store.loadFailuresMu.Lock()
	defer store.loadFailuresMu.Unlock()

	failures := make([]TemplateLoadFailure, len(store.loadFailures))
	copy(failures, store.loadFailures)
	sort.SliceStable(failures, func(i, j int) bool { return failures[i].Path < failures[j].Path })
	return failures
}

// recordDuplicateTemplateID keeps a template that was loaded and then dropped
// because another file already carries its id. The scan runs one of the two, so
// the user has to know which file it did not run: the alternative is a local
// template silently shadowed by a community one that sorts first.
func (store *Store) recordDuplicateTemplateID(path, id, keptPath string) {
	store.recordLoadFailure(path, fmt.Errorf("duplicate template id %q, already loaded from %s", id, keptPath))
}

// recordLoadFailure keeps a template the loader could not load so the scan can
// name it. It is safe to call from the goroutines the loader parses templates
// on.
func (store *Store) recordLoadFailure(path string, cause error) {
	if store == nil || cause == nil {
		return
	}
	store.loadFailuresMu.Lock()
	defer store.loadFailuresMu.Unlock()

	for _, recorded := range store.loadFailures {
		if recorded.Path == path && recorded.Cause != nil && recorded.Cause.Error() == cause.Error() {
			return
		}
	}
	store.loadFailures = append(store.loadFailures, TemplateLoadFailure{Path: path, Cause: cause})
}
