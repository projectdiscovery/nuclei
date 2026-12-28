package sink

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// A file the scan creates is private, and so is the directory it creates for
// it: results carry credentials and replayable requests.
func TestCreatesAPrivateFileAndDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "reports", "scan.jsonl")

	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("a")))
	require.NoError(t, writer.Commit())

	directory, err := os.Stat(filepath.Join(root, "reports"))
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, DirPermission, directory.Mode().Perm(), "a directory the scan creates is private")
	}

	file, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, FilePermission, file.Mode().Perm(), "an output file the scan creates is private")
	}
}

// Replace mode writes nothing at the destination before Commit, so a reader
// sees the previous file or the new one, never a half-written one. The commit
// itself replaces an existing file, which is the rename the Windows CI run
// proves too.
func TestReplaceKeepsThePreviousFileUntilCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("previous\n"), 0o644))

	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("new")))

	// before the commit the destination is untouched
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "previous\n", string(before))

	require.NoError(t, writer.Commit())

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new\n", string(after), "the commit replaces the existing file")

	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), tempPrefix+"*"))
	require.NoError(t, err)
	require.Empty(t, leftovers, "a committed sink leaves no temp file")
}

// A run killed in the middle of a record leaves a line without its newline.
// Append mode drops it on open and says how many bytes it dropped, so the file
// stays readable and the next record is not appended to a broken line.
func TestAppendDropsACutOffRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("first\nsecond-cut"), 0o644))

	var notices []string
	writer, err := Open(Options{Path: path, Mode: Append, Logf: func(format string, args ...any) {
		notices = append(notices, fmt.Sprintf(format, args...))
	}})
	require.NoError(t, err)
	require.Equal(t, len("second-cut"), writer.Dropped())
	require.Len(t, notices, 1)
	require.Contains(t, notices[0], "dropped 10 bytes")
	require.Contains(t, notices[0], path)

	require.NoError(t, writer.WriteLine([]byte("third")))
	require.NoError(t, writer.Commit())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\nthird\n", string(data))
}

// A file that already ends with a newline is left alone: the repair only drops
// what the previous run did not finish.
func TestAppendKeepsACompleteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("first\nsecond\n"), 0o644))

	var notices []string
	writer, err := Open(Options{Path: path, Mode: Append, Logf: func(format string, args ...any) {
		notices = append(notices, fmt.Sprintf(format, args...))
	}})
	require.NoError(t, err)
	require.Zero(t, writer.Dropped())
	require.Empty(t, notices)

	require.NoError(t, writer.WriteLine([]byte("third")))
	require.NoError(t, writer.Commit())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\nsecond\nthird\n", string(data))
}

// A file with no newline at all is one unfinished record, and nothing of it can
// be read: the repair leaves an empty file.
func TestAppendDropsAFileOfOneUnfinishedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("cut"), 0o644))

	writer, err := Open(Options{Path: path, Mode: Append})
	require.NoError(t, err)
	require.Equal(t, 3, writer.Dropped())
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Empty(t, data)
}

// Records written at the same time stay whole lines: one record is one write.
func TestConcurrentWritesKeepWholeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)

	const writers, records = 8, 50
	var group sync.WaitGroup
	group.Add(writers)
	for writerIndex := 0; writerIndex < writers; writerIndex++ {
		go func(writerIndex int) {
			defer group.Done()
			for record := 0; record < records; record++ {
				line := fmt.Sprintf("writer-%d-record-%d", writerIndex, record)
				require.NoError(t, writer.WriteLine([]byte(line)))
			}
		}(writerIndex)
	}
	group.Wait()
	require.NoError(t, writer.Commit())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	require.Len(t, lines, writers*records)

	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		require.Regexp(t, `^writer-\d+-record-\d+$`, line, "a line was interleaved with another")
		seen[line] = struct{}{}
	}
	require.Len(t, seen, writers*records, "every record is written exactly once")
}

// A write that fails is kept and reported once, at exit, rather than being
// forgotten by the writes after it.
func TestErrorIsStickyAndReportedAtExit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/full is how a write fails without filling a disk")
	}

	writer, err := Open(Options{Path: "/dev/full", Mode: Stream})
	require.NoError(t, err)

	writeErr := writer.WriteLine([]byte("first"))
	require.Error(t, writeErr)
	require.ErrorIs(t, writer.Err(), writeErr, "the first error is kept")
	require.Equal(t, writeErr, writer.WriteLine([]byte("again")), "later writes report the same error")
	require.ErrorIs(t, writer.Commit(), writeErr, "the close reports the error the writes hit")
	require.ErrorIs(t, writer.WriteLine([]byte("after the close")), writeErr, "a late write reports the latched error")
}

// A write that arrives after Commit is a caller that outlived the exit path.
// The file is closed and its report already decided, so the write is a no-op
// that reports what the close reported instead of latching a new failure.
func TestWriteAfterCommitIsANoOp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	writer, err := Open(Options{Path: path, Mode: Append})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("first")))
	require.NoError(t, writer.Commit(), "the first record is written")

	require.NoError(t, writer.WriteLine([]byte("after the commit")), "the close had nothing to report")
	require.NoError(t, writer.Err(), "a late write does not invent a failure")

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\n", string(data), "nothing is written after the commit")
}

// Stream mode writes the file as the scan goes: an output that is followed
// while the scan runs has to be readable before the scan ends. A file that
// already exists keeps the mode its owner gave it.
func TestStreamWritesAsItGoes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("previous\n"), 0o644))
	// the mode the file actually has: a restrictive umask takes bits off the
	// 0644 it is created with, and the sink must keep what the owner got
	fixture, err := os.Stat(path)
	require.NoError(t, err)

	writer, err := Open(Options{Path: path, Mode: Stream})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("first")))

	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\n", string(written), "the record is readable before the scan ends")

	file, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, fixture.Mode().Perm(), file.Mode().Perm(), "a file that already exists keeps its mode")
	}

	require.NoError(t, writer.WriteLine([]byte("second")))
	require.NoError(t, writer.Close())

	written, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\nsecond\n", string(written))
}

// A device has nothing on disk to flush: fsync on /dev/null, a pipe or a
// terminal fails with EINVAL, so committing a report written to one must not
// report a lost report. -o /dev/stdout and -se /dev/stdout go through this
// path, and a scan with findings used to exit 1 at the close for it.
func TestCommitToADeviceIsNotAFlushError(t *testing.T) {
	info, err := os.Stat(os.DevNull)
	if err != nil || info.Mode().IsRegular() {
		t.Skipf("%s is not a device on this platform", os.DevNull)
	}

	writer, err := Open(Options{Path: os.DevNull, Mode: Stream})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("a finding")))
	require.NoError(t, writer.Commit(), "a device has nothing to flush")
	require.NoError(t, writer.Err())
}

// A report written over an existing file keeps the mode its owner gave it, the
// same rule the stream and append modes follow. Only a file the sink creates
// gets the private default.
func TestReplaceKeepsTheModeOfAnExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports every writable file as 0666")
	}
	path := filepath.Join(t.TempDir(), "scan.json")
	require.NoError(t, os.WriteFile(path, []byte("previous\n"), 0o644))
	fixture, err := os.Stat(path)
	require.NoError(t, err)

	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("new")))
	require.NoError(t, writer.Commit())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, fixture.Mode().Perm(), info.Mode().Perm(), "the replacement took the destination's mode")
}

// A destination whose name is already at the filesystem's limit still commits:
// the temp name repeats a bounded prefix of it instead of the whole basename,
// which would leave no room for the suffix CreateTemp appends.
func TestReplaceCommitsANameAtTheLengthLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, strings.Repeat("n", 250))

	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("new")))
	require.NoError(t, writer.Commit())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new\n", string(data))
}

// TestTempPatternCutsOnRuneBoundary covers a long non-ASCII report name: the
// temp name repeats the basename cut to maxTempBaseName bytes, and a filesystem
// that refuses a name which is not valid UTF-8 (APFS does) rejects a cut through
// the middle of a multi-byte character.
func TestTempPatternCutsOnRuneBoundary(t *testing.T) {
	// the four bytes of the rune straddle the cut at maxTempBaseName
	base := strings.Repeat("a", maxTempBaseName-2) + "😀" + ".json"
	require.Less(t, maxTempBaseName, len(base))
	require.False(t, utf8.RuneStart(base[maxTempBaseName]), "the rune starts before the cut and ends after it")

	pattern := tempPattern(filepath.Join(t.TempDir(), base))
	require.True(t, utf8.ValidString(pattern), "the cut leaves a whole character: %q", pattern)

	// and the name it builds is still the one the filesystem accepts
	dir := t.TempDir()
	file, err := os.CreateTemp(dir, pattern)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.True(t, utf8.ValidString(file.Name()))
}

// A name short enough to repeat whole is left alone, so the pattern a user can
// recognise stays.
func TestTempPatternKeepsAShortNameWhole(t *testing.T) {
	require.Equal(t, tempPrefix+"report.jsonl.tmp-", tempPattern("report.jsonl"))
}

// A Replace sink whose destination is not a regular file writes to it instead
// of renaming a regular file over it: -o and the plan can name a device, and
// replacing the device with a file would leave whoever reads the other end with
// nothing.
func TestReplaceWritesToADeviceWithoutReplacingIt(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("NUL is not addressable the way a device path is on unix")
	}
	path := os.DevNull
	before, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, before.Mode().IsRegular(), "this test needs a destination that is not a regular file")

	s, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, s.WriteLine([]byte(`{"a":1}`)))
	require.NoError(t, s.Commit())

	after, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, after.Mode().IsRegular(), "the device was replaced by a regular file")
	require.Equal(t, before.Mode(), after.Mode())
}

// A released sink never publishes what it wrote, so in Replace mode the temp
// file is all that is left of it: a killed checkpoint write or a file closed
// without a commit must not leave that temp file behind in the directory.
func TestReleaseRemovesTheUnpublishedTempFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.jsonl")

	writer, err := Open(Options{Path: path, Mode: Replace})
	require.NoError(t, err)
	require.NoError(t, writer.WriteLine([]byte("a finding")))
	require.NoError(t, writer.Release())

	require.NoFileExists(t, path, "a released sink does not publish")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "a released sink leaves no temp file behind")
}
