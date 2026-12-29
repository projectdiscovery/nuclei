package generators

import (
	"container/list"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	// defaultPayloadCacheBytes bounds the payload text a scan keeps in memory.
	// Every template that names the same wordlist reads it once and shares the
	// lines; the bound stops that sharing from growing with the scan.
	defaultPayloadCacheBytes int64 = 256 << 20

	// maxPayloadLineSize is the longest line a payload file may contain. A
	// longer line stops the read with an error that names the file, instead of
	// the scanner's bare "token too long".
	maxPayloadLineSize = 16 << 20

	// lineTerminatorBytes is the room the scanner needs past a line to find
	// its terminator, so a line of exactly maxPayloadLineSize still reads.
	lineTerminatorBytes = 2

	// lineHeaderBytes is what a line costs beyond its text: the slice that
	// holds the lines keeps a string header per line, 16 bytes on every
	// platform nuclei builds for.
	lineHeaderBytes int64 = 16
)

// payloadFileEntry is one payload file's lines, together with the file state
// they were read from.
type payloadFileEntry struct {
	key      string
	lines    []string
	bytes    int64
	modTime  time.Time
	fileSize int64
	// changeTime is the inode change time the lines were read from, where the
	// platform has one. A rewrite that keeps the size and the modification time
	// still moves it, so a copy that preserves timestamps cannot pass the old
	// lines off as the new file's.
	changeTime    time.Time
	hasChangeTime bool
	elem     *list.Element
}

// payloadFileCache keeps the lines of payload files keyed by the path the
// helper file loader resolves, so a wordlist named by many templates is held
// once instead of once per template. A cached copy is handed out only while
// the file's size and modification time still match the ones it was read from.
type payloadFileCache struct {
	mu       sync.Mutex
	maxBytes int64
	bytes    int64
	entries  map[string]*payloadFileEntry
	order    *list.List
	inflight map[string]*payloadRead
	hits     int
	misses   int
	reads    int
	waiters  int
}

// payloadRead is a read of one payload file that other callers wait on
// instead of reading the same file again.
type payloadRead struct {
	done  chan struct{}
	lines []string
	err   error
}

// payloadFiles is the cache shared by every payload generator in the process.
var payloadFiles = newPayloadFileCache(defaultPayloadCacheBytes)

func newPayloadFileCache(maxBytes int64) *payloadFileCache {
	return &payloadFileCache{
		maxBytes: maxBytes,
		entries:  make(map[string]*payloadFileEntry),
		order:    list.New(),
		inflight: make(map[string]*payloadRead),
	}
}

// budget returns the number of payload bytes the cache may hold.
func (c *payloadFileCache) budget() int64 {
	return c.maxBytes
}

// get returns the lines of a cached file when the file still looks the way it
// did when it was read, and counts the lookup.
func (c *payloadFileCache) get(key string, info os.FileInfo) ([]string, bool) {
	return c.lookup(key, info, true)
}

// peek is get without counting, for a lookup that only re-checks the cache.
func (c *payloadFileCache) peek(key string, info os.FileInfo) ([]string, bool) {
	return c.lookup(key, info, false)
}

func (c *payloadFileCache) lookup(key string, info os.FileInfo, count bool) ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		if count {
			c.misses++
		}
		return nil, false
	}
	if entry.fileSize != info.Size() || !entry.modTime.Equal(info.ModTime()) || !entry.matchesChangeTime(info) {
		c.removeLocked(entry)
		if count {
			c.misses++
		}
		return nil, false
	}
	c.order.MoveToFront(entry.elem)
	if count {
		c.hits++
	}
	return entry.lines, true
}

// matchesChangeTime reports whether the file still has the inode change time
// the lines were read from. Where the platform exposes no change time, or the
// entry predates it, there is nothing to compare and the size and modification
// time stand alone.
func (entry *payloadFileEntry) matchesChangeTime(info os.FileInfo) bool {
	if !entry.hasChangeTime {
		return true
	}
	current, ok := changeTimeOf(info)
	if !ok {
		return true
	}
	return current.Equal(entry.changeTime)
}

// put stores the lines of a file and evicts the least recently used entries
// until the cache is back within its budget. A file larger than the whole
// budget is not stored at all, so one big wordlist cannot flush the cache.
func (c *payloadFileCache) put(key string, info os.FileInfo, lines []string) {
	if len(lines) == 0 {
		return
	}
	// the slice that holds the lines is as large as its capacity, not its
	// length, so a grown slice is charged for what it actually retains
	size := int64(cap(lines)) * lineHeaderBytes
	for _, line := range lines {
		size += int64(len(line))
	}
	if size == 0 || size > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.entries[key]; ok {
		c.removeLocked(existing)
	}
	changeTime, hasChangeTime := changeTimeOf(info)
	entry := &payloadFileEntry{
		key:           key,
		lines:         lines,
		bytes:         size,
		modTime:       info.ModTime(),
		fileSize:      info.Size(),
		changeTime:    changeTime,
		hasChangeTime: hasChangeTime,
	}
	entry.elem = c.order.PushFront(entry)
	c.entries[key] = entry
	c.bytes += size

	for c.bytes > c.maxBytes {
		oldest, ok := c.order.Back().Value.(*payloadFileEntry)
		if !ok {
			break
		}
		c.removeLocked(oldest)
	}
}

// ClearPayloadFileCache drops every payload file the process keeps in memory.
// SDK users get this when a NucleiEngine is closed, so the lines of its
// wordlists are not kept after its templates are gone.
func ClearPayloadFileCache() {
	payloadFiles.clear()
}

// clear drops every entry. Reads in flight are left to finish.
func (c *payloadFileCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*payloadFileEntry)
	c.order.Init()
	c.bytes = 0
}

// removeLocked drops an entry from the map, the recency list and the byte
// count. The caller holds the cache lock.
func (c *payloadFileCache) removeLocked(entry *payloadFileEntry) {
	delete(c.entries, entry.key)
	c.order.Remove(entry.elem)
	c.bytes -= entry.bytes
}

// readOnce runs read for the file named by key in the state info describes, or
// waits for the read another caller started of the same file state and returns
// its result. A failed read is not remembered, so the next caller tries again.
func (c *payloadFileCache) readOnce(key string, info os.FileInfo, read func() ([]string, error)) ([]string, error) {
	// a read is about one version of the file: a caller that sees a newer
	// version must not be served the lines of the one being read
	inflightKey := fmt.Sprintf("%s\x00%d\x00%d", key, info.Size(), info.ModTime().UnixNano())
	// the change time is part of the version: a caller that stats a rewrite
	// keeping the size and the modification time must not join the read of the
	// file it replaced
	if changeTime, ok := changeTimeOf(info); ok {
		inflightKey += fmt.Sprintf("\x00%d", changeTime.UnixNano())
	}

	c.mu.Lock()
	if pending, ok := c.inflight[inflightKey]; ok {
		c.waiters++
		c.mu.Unlock()
		<-pending.done
		return pending.lines, pending.err
	}
	pending := &payloadRead{done: make(chan struct{})}
	c.inflight[inflightKey] = pending
	c.mu.Unlock()

	lines, err := read()

	c.mu.Lock()
	pending.lines, pending.err = lines, err
	delete(c.inflight, inflightKey)
	c.mu.Unlock()
	close(pending.done)

	return lines, err
}

// stats reports the cache hits and misses so a caller can check that a second
// read of the same file was served from memory.
func (c *payloadFileCache) stats() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// noteFileRead records that a payload file was read from disk, which is what a
// caller that waits for another read is spared.
func (c *payloadFileCache) noteFileRead() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
}

// fileReads reports how many payload files were read from disk.
func (c *payloadFileCache) fileReads() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// waiting reports how many callers are waiting for a read another caller
// started.
func (c *payloadFileCache) waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiters
}

// size returns the number of payload bytes the cache holds.
func (c *payloadFileCache) size() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// count returns the number of files the cache holds.
func (c *payloadFileCache) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
