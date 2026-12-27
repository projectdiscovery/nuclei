package sink

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// Registry owns the artifacts of one scan, so the exit path closes them once
// and reports what was lost in one place instead of at every write.
type Registry struct {
	mu      sync.Mutex
	entries []entry
	closed  bool
	err     error
}

type entry struct {
	name   string
	closer io.Closer
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Track adds an artifact to the registry. A registry that is already closed
// closes the artifact at once, so a late one cannot outlive the exit path.
func (r *Registry) Track(name string, closer io.Closer) {
	if closer == nil {
		return
	}
	r.mu.Lock()
	if !r.closed {
		r.entries = append(r.entries, entry{name: name, closer: closer})
		r.mu.Unlock()

		return
	}
	r.mu.Unlock()

	_ = closer.Close()
}

// CloseAll closes every tracked artifact once and returns their errors, one
// per artifact, so the exit path can report a lost report as one line per file.
// A second call returns the result of the first and closes nothing again.
func (r *Registry) CloseAll() error {
	r.mu.Lock()
	if r.closed {
		err := r.err
		r.mu.Unlock()

		return err
	}
	r.closed = true
	entries := r.entries
	r.entries = nil
	r.mu.Unlock()

	// errors.Join puts every artifact on its own line: the exit path prints
	// this once, and a lost report is read as one line per file, naming the
	// path and what went wrong with it.
	var errs []error
	for _, tracked := range entries {
		if closeErr := tracked.closer.Close(); closeErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tracked.name, closeErr))
		}
	}
	err := errors.Join(errs...)

	r.mu.Lock()
	r.err = err
	r.mu.Unlock()

	return err
}
