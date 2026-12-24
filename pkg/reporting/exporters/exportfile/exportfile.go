// Package exportfile holds the file checks and the file policy shared by the
// exporters that write their report when the scan ends.
package exportfile

import (
	"os"
	"path/filepath"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
)

// Report is a report file a scan writes. It is a sink, plus the rule that a
// file the user created keeps the mode they gave it: a pipeline that shares a
// report between two accounts must not break because a scan tightened it.
type Report struct {
	*sink.Sink
	// previous is the mode of the report that was already at the path, when
	// the report is written to a temp file and renamed over it.
	previous os.FileMode
}

// OpenStream opens a report written as the scan runs, which a reader can
// follow while it runs.
func OpenStream(path string, logf func(string, ...any)) (*Report, error) {
	return open(path, sink.Stream, logf)
}

// OpenReplace opens a report written once, at the end: nothing is visible at
// the path until Commit, so a reader never sees a half-written document.
func OpenReplace(path string, logf func(string, ...any)) (*Report, error) {
	return open(path, sink.Replace, logf)
}

func open(path string, mode sink.Mode, logf func(string, ...any)) (*Report, error) {
	// A device or a pipe such as /dev/stdout cannot be renamed over, so it is
	// written in place. A symlink is resolved first, so the rename replaces its
	// target and the link stays: streaming through the link would truncate the
	// previous report at the first finding, where a rename leaves it whole until
	// Commit. A dangling link has no target to replace, so it streams and the
	// target is created through it.
	if mode == sink.Replace {
		if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
			mode = sink.Stream
		} else if resolved, err := filepath.EvalSymlinks(path); err == nil {
			path = resolved
		} else if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			mode = sink.Stream
		}
	}
	previous := os.FileMode(0)
	if info, err := os.Stat(path); err == nil {
		previous = info.Mode().Perm()
	}
	writer, err := sink.Open(sink.Options{Path: path, Mode: mode, Logf: logf})
	if err != nil {
		return nil, err
	}
	report := &Report{Sink: writer}
	if previous != 0 && previous != sink.FilePermission {
		if mode == sink.Replace {
			// the rename replaces the file, so its mode is restored once the
			// new report is in place
			report.previous = previous
		} else {
			//nolint:errcheck // a filesystem without modes keeps the one it has.
			os.Chmod(path, previous)
		}
	}
	return report, nil
}

// Write writes the report's bytes.
func (r *Report) Write(data []byte) (int, error) {
	if err := r.Sink.Write(data); err != nil {
		return 0, err
	}
	return len(data), nil
}

// Commit finishes the report, and gives a report that was already at the path
// the mode its owner gave it.
func (r *Report) Commit() error {
	//nolint:staticcheck // QF1008 would rewrite this to r.Commit(), which is this method: it would call itself.
	if err := r.Sink.Commit(); err != nil {
		return err
	}
	if r.previous != 0 {
		//nolint:errcheck // a filesystem without modes keeps the one it has.
		os.Chmod(r.Path(), r.previous)
	}
	return nil
}

// Close commits the report.
func (r *Report) Close() error {
	return r.Commit()
}

// CheckWritable reports whether path can be created or written, so an exporter
// that only writes at the end of a scan fails at startup and not after hours of
// scanning. A file this call creates is removed again; an existing entry is left
// untouched, including a symlink whose target does not exist yet: Lstat sees the
// link itself, so the cleanup below never removes a link it did not create.
func CheckWritable(path string) error {
	_, statErr := os.Lstat(path)
	created := os.IsNotExist(statErr)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, sink.FilePermission)
	if err != nil {
		return errors.Wrap(err, "cannot write report file")
	}
	_ = file.Close()
	if created {
		_ = os.Remove(path)
	}
	return nil
}
