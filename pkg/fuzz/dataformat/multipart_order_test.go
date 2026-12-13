package dataformat

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const orderedMultipartBody = "--XB\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n1\r\n" +
	"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nAAA\r\n" +
	"--XB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n2\r\n" +
	"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.png\"\r\nContent-Type: image/png\r\n\r\nBBB\r\n" +
	"--XB\r\nContent-Disposition: form-data; name=\"m\"\r\n\r\n3\r\n--XB--\r\n"

func newOrderedForm(t *testing.T) *MultiPartForm {
	t.Helper()
	form := NewMultiPartForm()
	require.NoError(t, form.ParseBoundary("multipart/form-data; boundary=XB"))
	return form
}

func fieldNames(body string) []string {
	var names []string
	for _, line := range strings.Split(body, "\r\n") {
		if strings.HasPrefix(line, "Content-Disposition:") {
			start := strings.Index(line, `name="`) + len(`name="`)
			names = append(names, line[start:start+strings.Index(line[start:], `"`)])
		}
	}
	return names
}

func TestMultiPartDecodeKeepsFieldOrder(t *testing.T) {
	// a Go map would give a different order between runs
	for i := 0; i < 20; i++ {
		form := newOrderedForm(t)
		kv, err := form.Decode(orderedMultipartBody)
		require.NoError(t, err)

		var keys []string
		kv.Iterate(func(key string, _ any) bool {
			keys = append(keys, key)
			return true
		})
		require.Equal(t, []string{"z", "f", "a", "m"}, keys)

		encoded, err := form.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, []string{"z", "f", "f", "a", "m"}, fieldNames(encoded))
	}
}

func TestMultiPartEncodeKeepsEachFileMetadata(t *testing.T) {
	form := newOrderedForm(t)
	kv, err := form.Decode(orderedMultipartBody)
	require.NoError(t, err)

	encoded, err := form.Encode(kv)
	require.NoError(t, err)
	require.Contains(t, encoded, "filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nAAA")
	require.Contains(t, encoded, "filename=\"b.png\"\r\nContent-Type: image/png\r\n\r\nBBB")

	first, ok := form.GetFileMetadata("f")
	require.True(t, ok)
	require.Equal(t, FileMetadata{ContentType: "text/plain", Filename: "a.txt"}, first)
}

func TestMultiPartSetFileMetadataOverridesDecoded(t *testing.T) {
	form := newOrderedForm(t)
	kv, err := form.Decode(orderedMultipartBody)
	require.NoError(t, err)

	form.SetFileMetadata("f", FileMetadata{ContentType: "application/x-php", Filename: "shell.php"})
	encoded, err := form.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(encoded, "filename=\"shell.php\"\r\nContent-Type: application/x-php"))
	require.NotContains(t, encoded, "b.png")
}

func TestMultiPartDecodeRepeatedValueAndUnnamedPart(t *testing.T) {
	body := "--XB\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n1\r\n" +
		"--XB\r\nContent-Disposition: form-data\r\n\r\nskipped\r\n" +
		"--XB\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n2\r\n--XB--\r\n"
	form := newOrderedForm(t)
	kv, err := form.Decode(body)
	require.NoError(t, err)
	require.Equal(t, []string{"1", "2"}, kv.Get("t"))
	_, ok := kv.Lookup("")
	require.False(t, ok)
}
