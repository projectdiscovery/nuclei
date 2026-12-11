// Package sink is the one place nuclei opens a file for scan output.
//
// A scan artifact is a file someone else reads later, so the sink owns what
// every writer would otherwise decide for itself: the permission the file is
// created with, whether a half-written file can be seen at all, and what a
// write that fails means for the ones after it. Results carry credentials,
// extracted response data and replayable requests, so a file the scan creates
// is private to the user, and so is every directory it creates for it.
package sink

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// FilePermission is the mode of every file the sink creates. Results can
	// carry credentials, so the file is not readable by other users.
	FilePermission os.FileMode = 0o600
	// DirPermission is the mode of every directory the sink creates for them.
	DirPermission os.FileMode = 0o700
	// tempPrefix names the file Replace mode writes before it is committed. A
	// run that is killed leaves one behind, and the next Open removes it.
	tempPrefix = ".nuclei-"
	// renameAttempts bounds the retries of a rename over an existing file.
	renameAttempts = 5
)

// Mode is how a sink treats what the destination already holds.
type Mode int

const (
	// Replace writes the file from scratch. The writes go to a temp file in the
	// same directory, and only Commit makes them visible, so a reader sees the
	// previous file or the new one and never a half-written one. It is the mode
	// for a format that is one document, such as a JSON array.
	Replace Mode = iota + 1
	// Stream writes the file from scratch as it is written: the file is
	// truncated on Open and every record is visible once it is written, which is
	// what an output someone follows while the scan runs needs.
	Stream
	// Append adds records to the file, keeping what it already holds, as
	// -resume does with an output file. A record cut off by an earlier run is
	// removed on Open so the file stays readable.
	Append
)

// Options configure a sink.
type Options struct {
	// Path is the file to write.
	Path string
	// Mode is how the file is written.
	Mode Mode
	// Logf receives the notice about a repaired file. Nil silences it.
	Logf func(format string, args ...any)
}

// Sink writes one file for a scan.
type Sink struct {
	mu   sync.Mutex
	opts Options

	file    *os.File
	temp    string
	err     error
	dropped int
	closed  bool
}

// Open creates the sink for options.Path, creating its directory if needed.
//
// In Replace mode nothing is written to the destination until Commit: the file
// is opened as a temp file next to it, so a scan that is killed leaves the
// previous file as it was. In Append mode the file is opened for appending, and
// a last record cut off by an earlier run is dropped, which is reported to
// Options.Logf with the number of bytes.
func Open(options Options) (*Sink, error) {
	if options.Path == "" {
		return nil, errors.New("no output file")
	}
	directory := filepath.Dir(options.Path)
	if directory != "" && directory != "." {
		if err := os.MkdirAll(directory, DirPermission); err != nil {
			return nil, fmt.Errorf("create output directory %q: %w", directory, err)
		}
	}

	s := &Sink{opts: options}
	switch options.Mode {
	case Replace:
		if err := s.openReplace(); err != nil {
			return nil, err
		}
	case Stream:
		if err := s.openStream(); err != nil {
			return nil, err
		}
	case Append:
		if err := s.openAppend(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown output mode %d", options.Mode)
	}

	return s, nil
}

// openStream truncates the file and writes it as the scan goes.
func (s *Sink) openStream() error {
	file, err := os.OpenFile(s.opts.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, FilePermission)
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	s.file = file
	s.private()

	return nil
}

// private makes a file the sink took over private to its user, when the
// filesystem allows it. A file this sink creates is already 0600.
func (s *Sink) private() {
	//nolint:errcheck // a filesystem without modes keeps the one it has.
	s.file.Chmod(FilePermission)
}

// openReplace opens the temp file the replacement is written to.
func (s *Sink) openReplace() error {
	// a temp file an earlier run was killed before committing
	s.removeStaleTemps()

	file, err := os.CreateTemp(filepath.Dir(s.opts.Path), tempPrefix+filepath.Base(s.opts.Path)+".tmp-")
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	if err := file.Chmod(FilePermission); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())

		return fmt.Errorf("set output file permission: %w", err)
	}
	s.file, s.temp = file, file.Name()

	return nil
}

// openAppend opens the existing file for appending and repairs its last record.
func (s *Sink) openAppend() error {
	file, err := os.OpenFile(s.opts.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, FilePermission)
	if err != nil {
		return fmt.Errorf("open output file: %w", err)
	}
	s.file = file
	s.private()

	return s.repairTail()
}

// repairTail drops a last record that the file ends without a newline after,
// which is what a run killed in the middle of a write leaves. A record without
// its newline is not readable, so keeping its bytes buys nothing, and the next
// record would otherwise be appended to it.
func (s *Sink) repairTail() error {
	info, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("read output file size: %w", err)
	}
	if info.Size() == 0 {
		return nil
	}

	last, err := s.lastNewline(info.Size())
	if err != nil {
		return err
	}
	if last == info.Size()-1 {
		return nil
	}

	dropped := info.Size() - last - 1
	if err := s.file.Truncate(last + 1); err != nil {
		return fmt.Errorf("repair output file: %w", err)
	}
	s.dropped = int(dropped)
	if s.opts.Logf != nil {
		s.opts.Logf("Repaired %s: dropped %d bytes of a record the previous run left unfinished", s.opts.Path, dropped)
	}

	return nil
}

// lastNewline returns the offset of the last newline in the file, or -1 when
// the file has none.
func (s *Sink) lastNewline(size int64) (int64, error) {
	const chunk = 32 * 1024
	buffer := make([]byte, chunk)
	for end := size; end > 0; {
		start := max(end-chunk, 0)
		if _, err := s.file.ReadAt(buffer[:end-start], start); err != nil {
			return 0, fmt.Errorf("read output file: %w", err)
		}
		if index := bytes.LastIndexByte(buffer[:end-start], '\n'); index >= 0 {
			return start + int64(index), nil
		}
		end = start
	}

	return -1, nil
}

// removeStaleTemps removes temp files an earlier run was killed before
// committing. Only files this sink's naming scheme produced are touched.
func (s *Sink) removeStaleTemps() {
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(s.opts.Path), tempPrefix+filepath.Base(s.opts.Path)+".tmp-*"))
	if err != nil {
		return
	}
	for _, match := range matches {
		_ = os.Remove(match)
	}
}

// WriteLine writes one record as one line, in a single write, so a record is
// never interleaved with another and a killed run leaves whole lines.
func (s *Sink) WriteLine(line []byte) error {
	record := make([]byte, 0, len(line)+1)
	record = append(record, line...)
	record = append(record, '\n')

	return s.Write(record)
}

// Write writes data as it is.
func (s *Sink) Write(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.err != nil {
		return s.err
	}
	if s.closed {
		s.err = errors.New("output file is closed")

		return s.err
	}
	if _, err := s.file.Write(data); err != nil {
		s.err = fmt.Errorf("write output file: %w", err)

		return s.err
	}

	return nil
}

// Commit makes what was written durable and, in Replace mode, visible at the
// destination. It is safe to call more than once.
func (s *Sink) Commit() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return s.err
	}
	s.closed = true

	if s.err != nil {
		_ = s.file.Close()
		s.removeTemp()

		return s.err
	}
	if err := s.file.Sync(); err != nil {
		s.err = fmt.Errorf("flush output file: %w", err)
	}
	if err := s.file.Close(); err != nil && s.err == nil {
		s.err = fmt.Errorf("close output file: %w", err)
	}
	if s.opts.Mode == Replace {
		if s.err == nil {
			s.err = renameOver(s.temp, s.opts.Path)
		}
		if s.err != nil {
			s.removeTemp()
		}
	}

	return s.err
}

// Close commits the sink and reports what went wrong, if anything did.
func (s *Sink) Close() error {
	return s.Commit()
}

// Err returns the first error the sink hit, so a caller can report a lost
// report at exit rather than once per write.
func (s *Sink) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

// Dropped returns the number of bytes the repair of an appended file removed.
func (s *Sink) Dropped() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.dropped
}

// Path returns the file the sink writes.
func (s *Sink) Path() string {
	return s.opts.Path
}

// removeTemp removes the temp file, if one was created.
func (s *Sink) removeTemp() {
	if s.temp != "" {
		_ = os.Remove(s.temp)
	}
}

// renameOver replaces path with the committed temp file. Windows refuses the
// rename while another process has the destination open, so it is retried;
// elsewhere the first call replaces it.
func renameOver(temp, path string) error {
	var err error
	for attempt := 0; attempt < renameAttempts; attempt++ {
		if err = os.Rename(temp, path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
	}

	return fmt.Errorf("replace output file: %w", err)
}
