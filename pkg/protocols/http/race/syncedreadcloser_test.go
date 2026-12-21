package race

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// errReader fails every read.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errReader) Close() error             { return nil }

func newBody(t *testing.T, s string) *SyncedReadCloser {
	t.Helper()

	r, err := NewSyncedReadCloser(io.NopCloser(strings.NewReader(s)))
	if err != nil {
		t.Fatalf("NewSyncedReadCloser: %v", err)
	}
	return r
}

// The retry loop resends the same body without rewinding it, so a body that has
// been read to EOF has to serve the whole content again. This is the contract
// httpbody.Body keeps ("it rewinds to the start once it returns io.EOF"), and
// wrapping the body must not lose it.
func TestReadRewindsAfterEOF(t *testing.T) {
	r := newBody(t, "hello world")
	r.OpenGate()

	first, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	if string(first) != "hello world" {
		t.Fatalf("first read = %q", first)
	}

	second, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if string(second) != "hello world" {
		t.Fatalf("second read after EOF = %q, want the whole body again", second)
	}
}

func TestSeekStartHonorsOffset(t *testing.T) {
	r := newBody(t, "0123456789")
	r.OpenGate()

	pos, err := r.Seek(4, io.SeekStart)
	if err != nil {
		t.Fatalf("Seek: %v", err)
	}
	if pos != 4 {
		t.Fatalf("position = %d, want 4", pos)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(rest) != "456789" {
		t.Fatalf("read after Seek(4, SeekStart) = %q, want %q", rest, "456789")
	}
}

func TestSeekEndOffsetsFromEnd(t *testing.T) {
	r := newBody(t, "0123456789")
	r.OpenGate()

	pos, err := r.Seek(-3, io.SeekEnd)
	if err != nil {
		t.Fatalf("Seek: %v", err)
	}
	if pos != 7 {
		t.Fatalf("position = %d, want 7", pos)
	}
	tail, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(tail) != "789" {
		t.Fatalf("read after Seek(-3, SeekEnd) = %q, want %q", tail, "789")
	}
}

func TestSeekRejectsPositionsOutsideTheBody(t *testing.T) {
	cases := []struct {
		name   string
		offset int64
		whence int
	}{
		{"negative start", -1, io.SeekStart},
		{"past end from start", 11, io.SeekStart},
		{"past end from end", 1, io.SeekEnd},
		{"negative current", -1, io.SeekCurrent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newBody(t, "0123456789")
			r.OpenGate()

			if _, err := r.Seek(tc.offset, tc.whence); err == nil {
				t.Fatalf("Seek(%d, %d) succeeded, want an error", tc.offset, tc.whence)
			}
		})
	}
}

// The gate is the start signal for a race request: the tail read has to stay
// blocked until it opens, and then complete promptly.
func TestOpenGateReleasesBlockedReader(t *testing.T) {
	r := newBody(t, "payload")

	// Recorded before the opener launches: a pause between the two would let the
	// gate open first and make the elapsed check fail on a working gate.
	start := time.Now()
	go func() {
		time.Sleep(20 * time.Millisecond)
		r.OpenGate()
	}()

	body, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(body) != "payload" {
		t.Fatalf("read = %q", body)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("the tail read returned after %s without waiting for the gate", elapsed)
	}
}

// Turning the gate off has to release a read already waiting on it, otherwise
// a caller that gives up on the race leaves the transport blocked.
func TestSetOpenGateFalseReleasesBlockedReader(t *testing.T) {
	r := newBody(t, "payload")

	go func() {
		time.Sleep(20 * time.Millisecond)
		r.SetOpenGate(false)
	}()

	type readResult struct {
		body string
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		body, err := io.ReadAll(r)
		done <- readResult{body: string(body), err: err}
	}()

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("read: %v", got.err)
		}
		if got.body != "payload" {
			t.Fatalf("read = %q", got.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the read stayed blocked after the gate was turned off")
	}
}

func TestOpenGateAfterTimeoutReleasesWaiters(t *testing.T) {
	r, err := NewOpenGateWithTimeout(io.NopCloser(strings.NewReader("payload")), 20*time.Millisecond)
	if err != nil {
		t.Fatalf("NewOpenGateWithTimeout: %v", err)
	}

	body, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(body) != "payload" {
		t.Fatalf("read = %q", body)
	}
}

// A body that cannot be buffered has to be reported: handing back a nil reader
// turns the request into one without a body.
func TestNewSyncedReadCloserReportsReadError(t *testing.T) {
	r, err := NewSyncedReadCloser(errReader{})
	if err == nil {
		t.Fatalf("NewSyncedReadCloser returned %v and no error", r)
	}
	if r != nil {
		t.Fatalf("NewSyncedReadCloser returned a reader alongside an error")
	}
}

// An empty request body is still a race copy's body: it has to wait for the gate
// too, or the copy that finishes first reports EOF before the others are
// released (CodeRabbit on #9074).
func TestEmptyBodyWaitsForTheGate(t *testing.T) {
	r := newBody(t, "")

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(r)
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("the empty body read returned after %s without waiting for the gate: %v", time.Since(start), err)
	case <-time.After(50 * time.Millisecond):
	}

	r.OpenGate()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the empty body read did not finish after the gate opened")
	}
}

// A zero-length destination read is not a read of the body and must not block.
func TestZeroLengthReadDoesNotWaitForTheGate(t *testing.T) {
	r := newBody(t, "payload")

	done := make(chan struct{})
	go func() {
		if n, err := r.Read(nil); n != 0 || err != nil {
			t.Errorf("Read(nil) = %d, %v", n, err)
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("a zero-length read waited for the gate")
	}
	r.OpenGate()
}
