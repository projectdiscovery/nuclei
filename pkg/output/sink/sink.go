package sink

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unicode/utf8"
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
	// maxTempBaseName bounds the basename a temp name repeats, so the name
	// CreateTemp builds stays under the filesystem's limit.
	maxTempBaseName = 64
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

// Options is the argument of Open and Probe: the file a report is written to,
// and how. The fields are flat so a caller can name the path and the mode in one
// value.
type Options struct {
	// Path is the file the sink writes. An empty path means nothing to write,
	// which Probe reports as writable.
	Path string
	// Mode is how the file is written.
	Mode Mode
	// FileMode and DirMode are the modes of the file and of the directories the
	// sink creates. Zero means the defaults: FilePermission and DirPermission.
	// A file that already exists keeps the mode it has.
	FileMode os.FileMode
	DirMode  os.FileMode
	// Logf receives the notice about a repaired file. Nil silences it.
	Logf func(format string, args ...any)
}

// fileMode returns the mode a file the sink creates gets.
func (o Options) fileMode() os.FileMode {
	if o.FileMode == 0 {
		return FilePermission
	}

	return o.FileMode
}

// dirMode returns the mode a directory the sink creates gets.
func (o Options) dirMode() os.FileMode {
	if o.DirMode == 0 {
		return DirPermission
	}

	return o.DirMode
}

// Sink writes one file for a scan.
type Sink struct {
	mu   sync.Mutex
	path string
	opts Options

	file    *os.File
	temp    string
	err     error
	dropped int
	closed  bool
}

// Open creates the sink for opts.Path, creating its directory if needed.
//
// In Replace mode nothing is written to the destination until Commit: the file
// is opened as a temp file next to it, so a scan that is killed leaves the
// previous file as it was. In Append mode the file is opened for appending, and
// a last record cut off by an earlier run is dropped, which is reported to
// opts.Logf with the number of bytes. A file the sink creates gets
// opts.FileMode, or FilePermission when that is zero; one that already exists
// keeps its mode.
func Open(opts Options) (*Sink, error) {
	return openFile(opts)
}

// Probe reports whether the sink could open its file, without writing to it and
// without truncating what is already there. The startup path uses it so a bad
// path fails the scan before the first result instead of at it.
func Probe(opts Options) error {
	if opts.Path == "" {
		return nil
	}
	directory := filepath.Dir(opts.Path)
	if directory != "" && directory != "." {
		if err := os.MkdirAll(directory, opts.dirMode()); err != nil {
			return fmt.Errorf("create output directory %q: %w", directory, err)
		}
	}
	file, err := os.OpenFile(opts.Path, os.O_CREATE|os.O_WRONLY, opts.fileMode())
	if err != nil {
		return err
	}

	return file.Close()
}

// In Replace mode nothing is written to the destination until Commit: the file
// is opened as a temp file next to it, so a scan that is killed leaves the
// previous file as it was. In Append mode the file is opened for appending, and
// a last record cut off by an earlier run is dropped, which is reported to
// opts.Logf with the number of bytes. A file the sink creates gets
// opts.FileMode; one that already exists keeps its mode.
func openFile(opts Options) (*Sink, error) {
	path := opts.Path
	if path == "" {
		return nil, errors.New("no output file")
	}
	directory := filepath.Dir(path)
	if directory != "" && directory != "." {
		if err := os.MkdirAll(directory, opts.dirMode()); err != nil {
			return nil, fmt.Errorf("create output directory %q: %w", directory, err)
		}
	}

	s := &Sink{path: path, opts: opts}
	switch opts.Mode {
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
		return nil, fmt.Errorf("unknown output mode %d", opts.Mode)
	}

	return s, nil
}

// openStream truncates the file and writes it as the scan goes.
func (s *Sink) openStream() error {
	file, err := os.OpenFile(s.path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, s.opts.fileMode())
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	s.file = file

	return nil
}

// openReplace opens the temp file the replacement is written to.
func (s *Sink) openReplace() error {
	// A destination that is not a regular file - a device, a fifo, a socket -
	// is written directly: renaming a regular file over it would replace the
	// device with a file, and whoever reads the other end would never see the
	// document. The same stat decides the mode below, so it is read once here.
	info, statErr := os.Stat(s.path)
	if statErr == nil && !info.Mode().IsRegular() {
		file, err := os.OpenFile(s.path, os.O_WRONLY|os.O_TRUNC, s.opts.fileMode())
		if err != nil {
			return fmt.Errorf("open output file: %w", err)
		}
		s.file = file

		return nil
	}
	// a temp file an earlier run was killed before committing
	s.removeStaleTemps()

	file, err := os.CreateTemp(filepath.Dir(s.path), tempPattern(s.path))
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	// A file that already exists keeps the mode its owner gave it, so the
	// replacement takes the destination's mode and only a new file gets the
	// sink's default.
	mode := s.opts.fileMode()
	if statErr == nil {
		mode = info.Mode().Perm()
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())

		return fmt.Errorf("set output file permission: %w", err)
	}
	s.file, s.temp = file, file.Name()

	return nil
}

// openAppend opens the existing file for appending and repairs its last record.
func (s *Sink) openAppend() error {
	file, err := os.OpenFile(s.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, s.opts.fileMode())
	if err != nil {
		return fmt.Errorf("open output file: %w", err)
	}
	s.file = file
	if err := s.repairTail(); err != nil {
		_ = file.Close()
		return err
	}

	return nil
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
	truncate := s.file.Truncate
	if runtime.GOOS == "windows" {
		// An O_APPEND handle cannot truncate on Windows. Use a separate
		// writable handle only when repairing an incomplete final record.
		truncate = func(size int64) error { return os.Truncate(s.path, size) }
	}
	if err := truncate(last + 1); err != nil {
		return fmt.Errorf("repair output file: %w", err)
	}
	s.dropped = int(dropped)
	if s.opts.Logf != nil {
		s.opts.Logf("Repaired %s: dropped %d bytes of a record the previous run left unfinished", s.path, dropped)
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

// tempPattern is the name os.CreateTemp builds the replacement from. A basename
// at the filesystem's limit leaves no room for the random suffix CreateTemp
// appends, so a long name is cut to a bounded prefix and marked with a hash of
// the whole name: two long names still get different patterns.
func tempPattern(path string) string {
	base := filepath.Base(path)
	if len(base) <= maxTempBaseName {
		return tempPrefix + base + ".tmp-"
	}
	sum := sha256.Sum256([]byte(base))
	// A filesystem that refuses a name which is not valid UTF-8 (APFS does)
	// cannot take a cut through a multi-byte character, so cut on a boundary.
	cut := maxTempBaseName
	for cut > 0 && !utf8.RuneStart(base[cut]) {
		cut--
	}

	return fmt.Sprintf("%s%.8x-%s.tmp-", tempPrefix, sum[:4], base[:cut])
}

// removeStaleTemps removes temp files an earlier run was killed before
// committing. Only files this sink's naming scheme produced are touched.
func (s *Sink) removeStaleTemps() {
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(s.path), tempPattern(s.path)+"*"))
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
	// The capacity is a hint and stops at the line itself: sizing it len(line)+1
	// makes the allocation expression overflow for a maximum-length slice.
	record := make([]byte, 0, len(line))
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
	// A write that arrives after Commit is a caller that outlived the scan's
	// exit path. The file is closed and its report already decided, so the
	// write is a no-op that reports what the close reported rather than
	// latching a second failure over it.
	if s.closed {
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
	// A pipe, a terminal or /dev/null has nothing on disk to flush, and fsync
	// on one fails with EINVAL, which would report a lost report for a scan
	// that wrote one to -o /dev/stdout.
	if info, statErr := s.file.Stat(); statErr == nil && info.Mode().IsRegular() {
		if err := s.file.Sync(); err != nil {
			s.err = fmt.Errorf("flush output file: %w", err)
		}
	}
	if err := s.file.Close(); err != nil && s.err == nil {
		s.err = fmt.Errorf("close output file: %w", err)
	}
	// A Replace sink that wrote straight to a destination which is not a
	// regular file has nothing to rename.
	if s.opts.Mode == Replace && s.temp != "" {
		if s.err == nil {
			s.err = renameOver(s.temp, s.path)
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

// Release closes the file without flushing it to disk, and in Replace mode
// without renaming it over the destination. It is for a caller that closes many
// files in a hot path, such as the response store evicting the least recently
// written one: a sync per file would put the disk in front of every stored
// response and hold the store's lock while it happened. What was written is in
// the page cache and reaches the disk with the rest of the scan's writes.
func (s *Sink) Release() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return s.err
	}
	s.closed = true

	if err := s.file.Close(); err != nil && s.err == nil {
		s.err = fmt.Errorf("close output file: %w", err)
	}
	// A released sink never publishes: in Replace mode what was written sits in
	// the temp file, and nothing will rename it, so it is removed here instead
	// of being left in the directory for the next run to find.
	s.removeTemp()

	return s.err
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
	return s.path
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
