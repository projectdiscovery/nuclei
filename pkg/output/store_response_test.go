package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// Two hosts that differ only in a dot or a dash are two hosts, and their
// stored responses must not land in one file.
func TestStoreResponseKeepsDistinctHostsInDistinctFiles(t *testing.T) {
	dir := t.TempDir()
	writer := &StandardWriter{storeResponse: true, storeResponseDir: dir}
	// the store keeps a bounded set of files open, and Windows will not remove a
	// directory while one is held, so the writer closes them before the temp
	// directory goes
	t.Cleanup(writer.Close)

	writer.WriteStoreDebugData("foo-bar.example.com", "template-id", "http", "response of the dashed host")
	writer.WriteStoreDebugData("foo.bar.example.com", "template-id", "http", "response of the dotted host")

	var files []string
	require.NoError(t, filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, path)
		}
		return nil
	}))
	require.Len(t, files, 2, "the two hosts wrote %d file(s): %v", len(files), files)

	var contents strings.Builder
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		contents.Write(data)
	}
	require.Contains(t, contents.String(), "dashed host")
	require.Contains(t, contents.String(), "dotted host")
}

// The name has to be usable on every platform the CLI ships for, so the same
// characters are refused everywhere.
func TestSanitizeFileNameIsPortable(t *testing.T) {
	for _, input := range []string{
		"https://foo-bar.example.com:8443/x",
		"[::1]:8080",
		"a*b?c<d>e|f\"g",
		"host. ",
		"..",
		"",
	} {
		name := sanitizeFileName(input)
		require.NotEmpty(t, name, input)
		require.True(t, utf8.ValidString(name), input)
		for _, bad := range []string{"/", "\\", ":", "*", "?", "\"", "<", ">", "|"} {
			require.NotContains(t, name, bad, input)
		}
		require.False(t, strings.HasSuffix(name, "."), input)
		require.False(t, strings.HasSuffix(name, " "), input)
	}
}

// A long host is cut on a character boundary, stays a valid name, and two long
// names that share a prefix stay distinct.
func TestSanitizeFileNameBoundsLengthAndStaysUnique(t *testing.T) {
	prefix := strings.Repeat("ü", 200)
	a := sanitizeFileName(prefix + "a.example.com")
	b := sanitizeFileName(prefix + "b.example.com")

	require.LessOrEqual(t, len(a), 160, "the name is %d bytes", len(a))
	require.True(t, utf8.ValidString(a))
	require.NotEqual(t, a, b)
}

// A host with multi-byte characters must not be cut in the middle of a
// character. The old code cut the host at 57 bytes before naming the file, so
// the stored name carried half a character and was no longer valid UTF-8.
func TestStoreResponseKeepsMultiByteHostNameValid(t *testing.T) {
	dir := t.TempDir()
	writer := &StandardWriter{storeResponse: true, storeResponseDir: dir}
	// the store keeps a bounded set of files open, and Windows will not remove a
	// directory while one is held, so the writer closes them before the temp
	// directory goes
	t.Cleanup(writer.Close)

	writer.WriteStoreDebugData(strings.Repeat("ü", 40)+".example.com", "template-id", "http", "response of the multi-byte host")

	var names []string
	require.NoError(t, filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			names = append(names, filepath.Base(path))
		}
		return nil
	}))
	require.Len(t, names, 1, "got %v", names)
	require.True(t, utf8.ValidString(names[0]), "the stored name is not valid UTF-8: %q", names[0])
}

// A colon in a host and an underscore are not the same character: replacing one
// with the other must not put two hosts' responses in one file.
func TestSanitizeFileNameKeepsReplacedCharactersDistinct(t *testing.T) {
	pairs := [][2]string{
		{"example.com:8080", "example.com_8080"},
		{"a?b", "a*b"},
		{"[::1]:8080", "___1__8080"},
	}
	for _, pair := range pairs {
		require.NotEqual(t, sanitizeFileName(pair[0]), sanitizeFileName(pair[1]), "%q and %q", pair[0], pair[1])
	}

	// a name that needs no replacement keeps its plain form
	require.Equal(t, "example.com", sanitizeFileName("https://example.com"))
	require.Equal(t, "foo-bar.example.com", sanitizeFileName("foo-bar.example.com"))
}
