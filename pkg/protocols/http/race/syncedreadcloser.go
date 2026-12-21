// Package race provides the request body used by the race condition mode.
//
// A race request sends the same request several times at once and holds every
// copy back until one moment, so that the copies reach the target together.
// The body is what carries the hold: it buffers the request body, and the read
// that would consume the tail of it waits for the gate.
package race

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// SyncedReadCloser is compatible with io.ReadSeeker and performs
// gate-based synced reads to enable race condition testing.
type SyncedReadCloser struct {
	data []byte
	p    int64

	// open is closed when the gate opens, which releases every read waiting on
	// it.
	open chan struct{}
	once sync.Once

	// blocking is read by the transport's read goroutine and written by
	// callers (SetOpenGate) and by Read itself, hence atomic.
	blocking atomic.Bool
}

// NewSyncedReadCloser buffers r and returns a body that holds its tail read
// until the gate opens. A body that cannot be buffered is an error: returning a
// reader without one would send the request without its body.
func NewSyncedReadCloser(r io.ReadCloser) (*SyncedReadCloser, error) {
	if r == nil {
		return nil, errors.New("race: no request body to synchronize")
	}
	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		return nil, fmt.Errorf("race: could not read the request body: %w", err)
	}

	s := &SyncedReadCloser{data: data, open: make(chan struct{})}
	s.blocking.Store(true)
	return s, nil
}

// NewOpenGateWithTimeout creates a new open gate with a timeout
func NewOpenGateWithTimeout(r io.ReadCloser, d time.Duration) (*SyncedReadCloser, error) {
	s, err := NewSyncedReadCloser(r)
	if err != nil {
		return nil, err
	}
	s.OpenGateAfter(d)
	return s, nil
}

// SetOpenGate sets the status of the blocking gate. Turning it off releases
// the reads already waiting on it.
func (s *SyncedReadCloser) SetOpenGate(status bool) {
	s.blocking.Store(status)
	if !status {
		s.OpenGate()
	}
}

// OpenGate opens the gate allowing all requests to be completed
func (s *SyncedReadCloser) OpenGate() {
	s.once.Do(func() { close(s.open) })
}

// OpenGateAfter schedules gate to be opened after a duration
func (s *SyncedReadCloser) OpenGateAfter(d time.Duration) {
	time.AfterFunc(d, s.OpenGate)
}

// Seek implements seek method for io.ReadSeeker. A position outside the body is
// an error and leaves the current position alone.
func (s *SyncedReadCloser) Seek(offset int64, whence int) (int64, error) {
	var pos int64
	switch whence {
	case io.SeekStart:
		pos = offset
	case io.SeekCurrent:
		pos = s.p + offset
	case io.SeekEnd:
		pos = int64(len(s.data)) + offset
	default:
		return s.p, fmt.Errorf("race: invalid whence %d", whence)
	}
	if pos < 0 || pos > int64(len(s.data)) {
		return s.p, fmt.Errorf("race: position %d is outside the body of %d bytes", pos, len(s.data))
	}
	s.p = pos
	return pos, nil
}

// Read implements read method for io.ReadSeeker. The read that would consume
// the tail of the body waits for the gate. Once the body is spent, the next
// read rewinds it and reports io.EOF, the way the body it wraps does: the retry
// loop resends the same reader without rewinding it.
func (s *SyncedReadCloser) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	// If the read would consume the tail of the body it blocks awaiting the sync
	// instruction. An empty body is all tail, so the same bound covers it: the
	// position is never negative and the buffer is not empty here, which makes
	// the sum at least one against a body of zero bytes. httpbody.SetString
	// installs a non-nil body even for an empty request, so without the wait an
	// empty POST read EOF before the gate opened and the race copies lost their
	// hold.
	if s.blocking.Load() && s.p+int64(len(p)) >= int64(len(s.data)) {
		<-s.open
		// Once the gate opens, disable blocking so that subsequent reads
		// (e.g. after the retryablehttp client seeks back and re-reads)
		// pass through without deadlocking.
		s.blocking.Store(false)
	}
	if s.p >= int64(len(s.data)) {
		s.p = 0
		return 0, io.EOF
	}
	n = copy(p, s.data[s.p:])
	s.p += int64(n)
	return n, nil
}

// Close closes an io.ReadSeeker
func (s *SyncedReadCloser) Close() error {
	return nil
}

// Len returns the length of data in reader
func (s *SyncedReadCloser) Len() int {
	return len(s.data)
}
