package output

import (
	"io"
	"maps"
	"slices"
	"sync"

	"go.uber.org/multierr"

	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
)

// artifact is one file a writer produces. It is opened on first use rather than
// in the constructor: a scan that never writes leaves the previous file as it
// was, so a template that fails to compile cannot truncate the last report, and
// a writer that is created and dropped holds no descriptor.
type artifact struct {
	opts     sink.Options
	registry *sink.Registry

	once   sync.Once
	closer io.WriteCloser
	err    error
}

func (a *artifact) configured() bool { return a != nil && a.opts.Path != "" }

// open opens the artifact once and returns it. An artifact without a path is
// nil, which callers read as "not configured".
func (a *artifact) open() (io.WriteCloser, error) {
	if !a.configured() {
		return nil, nil
	}
	a.once.Do(func() {
		opened, err := sink.Open(a.opts)
		if err != nil {
			a.err = err

			return
		}
		a.closer = &sinkWriter{sink: opened}
		if a.registry != nil {
			a.registry.Track(a.opts.Path, opened)
		}
	})

	return a.closer, a.err
}

// Check reports whether the artifact can be written, so a bad path fails the
// scan at startup instead of at the first record. It does not write or truncate.
func (a *artifact) Check() error {
	if !a.configured() {
		return nil
	}

	return sink.Probe(a.opts)
}

// resolve opens the artifact and caches the closer in the writer field the rest
// of the package reads. A closer set by a caller, as the tests do, is kept.
func (w *StandardWriter) resolve(a *artifact, cached *io.WriteCloser) (io.WriteCloser, error) {
	w.openMu.Lock()
	defer w.openMu.Unlock()

	if *cached != nil {
		return *cached, nil
	}
	closer, err := a.open()
	if err != nil {
		return nil, err
	}
	*cached = closer

	return closer, nil
}

// recordArtifactError keeps the first error an artifact hit, keyed by that
// artifact, so the exit path reports each lost report instead of only the first
// and a sink that keeps returning its error does not add one entry per write.
func (w *StandardWriter) recordArtifactError(artifact string, err error) {
	if err == nil {
		return
	}
	w.artifactErrMu.Lock()
	defer w.artifactErrMu.Unlock()
	if w.artifactErrs == nil {
		w.artifactErrs = make(map[string]error, 2)
	}
	if _, seen := w.artifactErrs[artifact]; seen {
		return
	}
	w.artifactErrs[artifact] = err
}

// Err returns the errors the artifacts hit, or nil. The exit path reports them
// once, after Close.
func (w *StandardWriter) Err() error {
	w.artifactErrMu.Lock()
	defer w.artifactErrMu.Unlock()

	if len(w.artifactErrs) == 0 {
		return nil
	}

	artifacts := slices.Sorted(maps.Keys(w.artifactErrs))
	errs := make([]error, 0, len(artifacts))
	for _, artifact := range artifacts {
		errs = append(errs, w.artifactErrs[artifact])
	}

	return multierr.Combine(errs...)
}
