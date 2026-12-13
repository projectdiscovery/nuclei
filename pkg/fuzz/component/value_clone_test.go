package component

import (
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func parseMultipartBody(t *testing.T) *Body {
	t.Helper()
	body := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nAAA\r\n" +
		"--XB\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nbob\r\n--XB--\r\n"
	req, err := retryablehttp.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=XB")

	b := NewBody()
	ok, err := b.Parse(req)
	require.NoError(t, err)
	require.True(t, ok)
	return b
}

func fieldValue(t *testing.T, c Component, field string) any {
	t.Helper()
	var got any
	require.NoError(t, c.Iterate(func(key string, value interface{}) error {
		if key == field {
			got = value
		}
		return nil
	}))
	return got
}

func TestCloneSetValueDoesNotLeakIntoOriginalList(t *testing.T) {
	original := parseMultipartBody(t)

	first := original.Clone()
	second := original.Clone()
	require.NoError(t, first.SetValue("f", "payload-1"))
	require.NoError(t, second.SetValue("f", "payload-2"))

	require.Equal(t, []interface{}{"AAA"}, fieldValue(t, original, "f"))
	require.Equal(t, []interface{}{"payload-1"}, fieldValue(t, first, "f"))
	require.Equal(t, []interface{}{"payload-2"}, fieldValue(t, second, "f"))

	rebuilt, err := original.Rebuild()
	require.NoError(t, err)
	got := make([]byte, 4096)
	n, _ := rebuilt.Body.Read(got)
	require.Contains(t, string(got[:n]), "AAA")
	require.NotContains(t, string(got[:n]), "payload")
}

func TestSetValueOnPlainFieldStillWorks(t *testing.T) {
	b := parseMultipartBody(t)
	c := b.Clone()
	require.NoError(t, c.SetValue("name", "alice"))
	require.Equal(t, "alice", fieldValue(t, c, "name"))
	require.Equal(t, "bob", fieldValue(t, b, "name"))
}
