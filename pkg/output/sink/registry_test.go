package sink

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// countedCloser records how often it was closed and fails when asked to.
type countedCloser struct {
	closes int
	err    error
}

func (c *countedCloser) Close() error {
	c.closes++

	return c.err
}

// The scan's own exit and the signal handler both close the artifacts, so a
// second close must close nothing again and must report what the first did.
func TestCloseAllClosesEveryArtifactOnce(t *testing.T) {
	registry := NewRegistry()
	written, failed := &countedCloser{}, &countedCloser{err: errors.New("no space left on device")}
	registry.Track("out/report.jsonl", written)
	registry.Track("out/trace.log", failed)

	err := registry.CloseAll()
	require.Error(t, err)
	require.Equal(t, 1, written.closes)
	require.Equal(t, 1, failed.closes)

	require.Equal(t, err, registry.CloseAll(), "a second close reports the first result")
	require.Equal(t, 1, written.closes, "a closed registry closes nothing again")
	require.Equal(t, 1, failed.closes)
}

// The exit path prints this error as it is, so every lost artifact is one line
// that names its own file and what failed on it.
func TestCloseAllNamesEachArtifactOnItsOwnLine(t *testing.T) {
	registry := NewRegistry()
	registry.Track("out/report.jsonl", &countedCloser{err: errors.New("no space left on device")})
	registry.Track("out/trace.log", &countedCloser{err: errors.New("input/output error")})

	require.Equal(t, []string{
		"out/report.jsonl: no space left on device",
		"out/trace.log: input/output error",
	}, strings.Split(registry.CloseAll().Error(), "\n"))
}

// An artifact tracked after the exit path closed the registry is closed at once,
// so one opened late cannot outlive the scan.
func TestTrackAfterCloseClosesAtOnce(t *testing.T) {
	registry := NewRegistry()
	require.NoError(t, registry.CloseAll())

	late := &countedCloser{}
	registry.Track("out/late.log", late)

	require.Equal(t, 1, late.closes)
}
