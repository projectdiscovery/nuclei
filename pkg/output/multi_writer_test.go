package output

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type recordingWriter struct {
	Writer
	err    error
	events int
}

func (w *recordingWriter) Write(*ResultEvent) error {
	w.events++
	return w.err
}

func (w *recordingWriter) WriteFailure(*InternalWrappedEvent) error {
	w.events++
	return w.err
}

func TestMultiWriterReachesEveryWriterAfterAnError(t *testing.T) {
	failing := &recordingWriter{err: errors.New("disk full")}
	next := &recordingWriter{}
	mw := NewMultiWriter(failing, next)

	err := mw.Write(&ResultEvent{})
	require.ErrorContains(t, err, "disk full")
	require.Equal(t, 1, next.events, "writer after a failing one must still get the result")

	err = mw.WriteFailure(&InternalWrappedEvent{})
	require.ErrorContains(t, err, "disk full")
	require.Equal(t, 2, next.events)
}

func TestMultiWriterStopsOnSuppressedResult(t *testing.T) {
	suppressing := &recordingWriter{err: ErrHoneypotSuppressed}
	next := &recordingWriter{}
	mw := NewMultiWriter(suppressing, next)

	err := mw.Write(&ResultEvent{})
	require.ErrorIs(t, err, ErrHoneypotSuppressed)
	require.Zero(t, next.events, "a suppressed result must not reach later writers")
}

func TestMultiWriterKeepsEarlierErrorWhenLaterWriterSuppresses(t *testing.T) {
	failing := &recordingWriter{err: errors.New("disk full")}
	suppressing := &recordingWriter{err: ErrHoneypotSuppressed}
	next := &recordingWriter{}
	mw := NewMultiWriter(failing, suppressing, next)

	err := mw.Write(&ResultEvent{})
	require.ErrorIs(t, err, ErrHoneypotSuppressed)
	require.ErrorContains(t, err, "disk full")
	require.Zero(t, next.events)
}

func TestMultiWriterKeepsEarlierErrorWhenLaterWriterSuppressesFailure(t *testing.T) {
	failing := &recordingWriter{err: errors.New("disk full")}
	suppressing := &recordingWriter{err: ErrHoneypotSuppressed}
	next := &recordingWriter{}
	mw := NewMultiWriter(failing, suppressing, next)

	err := mw.WriteFailure(&InternalWrappedEvent{})
	require.ErrorIs(t, err, ErrHoneypotSuppressed)
	require.ErrorContains(t, err, "disk full")
	require.Equal(t, 1, failing.events, "the writer before the suppression still ran")
	require.Equal(t, 1, suppressing.events)
	require.Zero(t, next.events, "a suppressed failure event must not reach later writers")

	// suppression alone, first in the chain, keeps later writers blocked too
	err = NewMultiWriter(&recordingWriter{err: ErrHoneypotSuppressed}, next).WriteFailure(&InternalWrappedEvent{})
	require.ErrorIs(t, err, ErrHoneypotSuppressed)
	require.NotContains(t, err.Error(), "disk full")
	require.Zero(t, next.events)
}

func TestMultiWriterWithoutWritersOrErrors(t *testing.T) {
	require.NoError(t, NewMultiWriter().Write(&ResultEvent{}))
	require.NoError(t, NewMultiWriter(&recordingWriter{}).WriteFailure(&InternalWrappedEvent{}))
}

// countWriter reports a fixed result count, as a writer that filtered some
// results would.
type countWriter struct {
	Writer
	count int
}

func (w *countWriter) ResultCount() int { return w.count }

// The scan's match count must not depend on the order the writers were added
// in. ResultCount used to return the first writer that reported a non-zero
// count, so a filtering writer placed first under-reported the scan: with 3 and
// 5 it answered 3.
func TestMultiWriterResultCountIsNotTheFirstWriter(t *testing.T) {
	mw := NewMultiWriter(&countWriter{count: 3}, &countWriter{count: 5})
	require.Equal(t, 5, mw.ResultCount())

	mw = NewMultiWriter(&countWriter{count: 5}, &countWriter{count: 3})
	require.Equal(t, 5, mw.ResultCount())

	// A writer that never counts (the stats writer reports 0) must not hide a
	// writer that does, in either order.
	mw = NewMultiWriter(&countWriter{count: 0}, &countWriter{count: 7})
	require.Equal(t, 7, mw.ResultCount())
	mw = NewMultiWriter(&countWriter{count: 7}, &countWriter{count: 0})
	require.Equal(t, 7, mw.ResultCount())

	mw = NewMultiWriter(&countWriter{count: 0}, &countWriter{count: 0})
	require.Zero(t, mw.ResultCount())
	require.Zero(t, NewMultiWriter().ResultCount())
}
