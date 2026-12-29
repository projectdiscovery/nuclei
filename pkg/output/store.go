package output

import (
	"fmt"
	"path/filepath"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
)

// defaultStoreHandles bounds how many stored response files one scan keeps
// open. A scan can see thousands of hosts, and a descriptor per host would hit
// the process limit long before the scan ends.
const defaultStoreHandles = 32

// responseStore writes the responses -sresp keeps, one file per host and
// template. It keeps a bounded number of files open and closes the one written
// least recently when it needs room, so a scan neither holds a descriptor per
// host nor pays an open and a close per response.
type responseStore struct {
	dir   string
	limit int

	mu     sync.Mutex
	open   map[string]*storedFile
	clock  uint64
	closed bool
	err    error
	record []byte
}

// storedFile is one open response file.
type storedFile struct {
	sink *sink.Sink
	used uint64
}

// newResponseStore returns a store for dir that keeps limit files open.
func newResponseStore(dir string, limit int) *responseStore {
	if limit <= 0 {
		limit = defaultStoreHandles
	}

	return &responseStore{dir: dir, limit: limit, open: make(map[string]*storedFile)}
}

// Write appends one response to the file of its host and template, and returns
// what went wrong instead of logging it: the caller reports it once, at exit.
func (s *responseStore) Write(host, templateID, eventType, data string) error {
	// the name is bounded and marked by sanitizeFileName: cutting the host and
	// the id here split multi-byte characters and could not keep two long names
	// apart
	path := filepath.Join(
		s.dir,
		sanitizeFileName(eventType),
		sanitizeFileName(fmt.Sprintf("%s_%s", host, templateID))+".txt",
	)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("response store is closed")
	}
	file, err := s.file(path)
	if err != nil {
		// One file that cannot be opened is that file's failure. Latching it
		// here would stop the responses of every other host and template from
		// being stored, so it is reported and the store carries on.
		return err
	}
	// Writes are serialized and the sink does not retain the slice. Reuse the
	// buffer for typical responses, without keeping large captures in memory.
	const maxRetainedRecord = 64 * 1024
	record := s.record[:0]
	if len(data) >= maxRetainedRecord {
		// len(data)+1 as an allocation size overflows for a maximum-length
		// slice, so the hint stops at the data and append grows for the newline.
		record = make([]byte, 0, len(data))
	}
	record = append(record, data...)
	record = append(record, '\n')
	if cap(record) <= maxRetainedRecord {
		s.record = record
	}
	if err := file.sink.Write(record); err != nil {
		// the sink keeps its own error; latching it here would drop every
		// response that comes after it, including the ones with a writable file
		return err
	}

	return nil
}

// file returns the open file for path, opening it, or closing the least
// recently used one when the store already holds as many as it may.
func (s *responseStore) file(path string) (*storedFile, error) {
	s.clock++
	if file, ok := s.open[path]; ok {
		file.used = s.clock

		return file, nil
	}
	if len(s.open) >= s.limit {
		s.evictLeastRecent()
	}

	opened, err := sink.Open(sink.Options{Path: path, Mode: sink.Append})
	if err != nil {
		return nil, err
	}
	file := &storedFile{sink: opened, used: s.clock}
	s.open[path] = file

	return file, nil
}

// evictLeastRecent closes the file that was written least recently.
func (s *responseStore) evictLeastRecent() {
	var (
		oldestPath string
		oldest     = ^uint64(0)
	)
	for path, file := range s.open {
		if file.used < oldest {
			oldest, oldestPath = file.used, path
		}
	}
	if oldestPath != "" {
		s.closeFile(oldestPath)
	}
}

// closeFile closes one open file and keeps its first error. It does not flush
// it: an eviction happens on almost every stored response, and a sync there
// would put the disk in the path of every request, under this lock.
func (s *responseStore) closeFile(path string) {
	file, ok := s.open[path]
	if !ok {
		return
	}
	delete(s.open, path)
	if err := file.sink.Release(); err != nil && s.err == nil {
		s.err = err
	}
}

// Close releases every open file without syncing, matching the original
// -sresp durability. It returns the first error and is safe to call again.
func (s *responseStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return s.err
	}
	s.closed = true
	s.record = nil
	for path := range s.open {
		s.closeFile(path)
	}

	return s.err
}
