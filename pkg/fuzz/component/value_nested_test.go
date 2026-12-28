package component

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func parsedBody(t *testing.T, contentType, body string) *Body {
	t.Helper()
	req, err := retryablehttp.NewRequest(http.MethodPost, "http://127.0.0.1/x", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	c := NewBody()
	ok, err := c.Parse(req)
	require.NoError(t, err)
	require.True(t, ok, "body did not parse")
	return c
}

func rebuildBody(t *testing.T, c *Body) string {
	t.Helper()
	rebuilt, err := c.Rebuild()
	require.NoError(t, err)
	raw, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	return string(raw)
}

// The document a rebuild writes is the one the flat map describes, whether the
// tree behind it was built for this payload or patched from an earlier one.
func TestRebuildWritesTheDocumentTheMapDescribes(t *testing.T) {
	const body = `{"a":{"b":"1","c":"2"},"d":"3"}`

	t.Run("one key changes", func(t *testing.T) {
		c := parsedBody(t, "application/json", body)
		require.NoError(t, c.SetValue("a~b", "zz"))
		require.JSONEq(t, `{"a":{"b":"zz","c":"2"},"d":"3"}`, rebuildBody(t, c))
	})

	t.Run("the payload equals the original value", func(t *testing.T) {
		c := parsedBody(t, "application/json", body)
		require.NoError(t, c.SetValue("a~b", "1"))
		require.JSONEq(t, body, rebuildBody(t, c))
	})

	t.Run("two keys change in turn", func(t *testing.T) {
		c := parsedBody(t, "application/json", body)
		require.NoError(t, c.SetValue("a~b", "zz"))
		require.JSONEq(t, `{"a":{"b":"zz","c":"2"},"d":"3"}`, rebuildBody(t, c))
		require.NoError(t, c.SetValue("d", "4"))
		require.JSONEq(t, `{"a":{"b":"zz","c":"2"},"d":"4"}`, rebuildBody(t, c))
	})

	t.Run("a value is put back", func(t *testing.T) {
		c := parsedBody(t, "application/json", body)
		require.NoError(t, c.SetValue("a~b", "zz"))
		require.JSONEq(t, `{"a":{"b":"zz","c":"2"},"d":"3"}`, rebuildBody(t, c))
		require.NoError(t, c.SetValue("a~b", "1"))
		require.JSONEq(t, body, rebuildBody(t, c))
	})
}

// A key the document did not have is added to the tree, and the patch that adds
// it writes the same document a full unflatten would.
func TestRebuildAfterAKeyIsAdded(t *testing.T) {
	const body = `{"a":{"b":"1"},"d":"3"}`
	c := parsedBody(t, "application/json", body)
	require.NoError(t, c.SetValue("a~c", "4"))
	require.JSONEq(t, `{"a":{"b":"1","c":"4"},"d":"3"}`, rebuildBody(t, c))
}

// A deleted key leaves the flat map, and the tree has to lose it too.
func TestRebuildAfterAKeyIsDeleted(t *testing.T) {
	const body = `{"a":{"b":"1"},"d":"3"}`
	c := parsedBody(t, "application/json", body)
	require.NoError(t, c.Delete("a~b"))
	out := rebuildBody(t, c)
	require.NotContains(t, out, `"b"`, "the deleted key is still in the document")
	require.Contains(t, out, `"d"`)
}

// The XML document keeps the same guarantees: the patched tree writes what a
// full unflatten would, and a payload equal to the value already there leaves
// the document as it arrived.
func TestRebuildXMLKeepsTheDocument(t *testing.T) {
	const body = `<r><a><b>1</b><c>2</c></a><d>3</d></r>`
	c := parsedBody(t, "application/xml", body)
	require.NoError(t, c.SetValue("r~a~b", "zz"))
	require.Equal(t, `<r><a><b>zz</b><c>2</c></a><d>3</d></r>`, rebuildBody(t, c))

	c = parsedBody(t, "application/xml", body)
	require.NoError(t, c.SetValue("r~a~b", "1"))
	require.Equal(t, body, rebuildBody(t, c))
}
