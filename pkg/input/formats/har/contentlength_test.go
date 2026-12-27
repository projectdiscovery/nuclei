package har

import (
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// requestOf parses one HAR document and returns the built request's body and the
// Content-Length header it carries.
func requestOf(t *testing.T, harJSON string) (contentLength string, body string) {
	t.Helper()
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		req, err := rr.BuildRequest()
		require.NoError(t, err)
		if req.Body != nil {
			data, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			body = string(data)
		}
		contentLength = req.Header.Get("Content-Length")
		return false
	}, "test.har"))
	return contentLength, body
}

func TestHARDeclaresTheLengthOfTheBodyItWrites(t *testing.T) {
	// The captured Content-Length belongs to the body the browser sent. A form
	// recorded as params is rebuilt here and escaped differently, so the captured
	// number would cut the rebuilt body: "x=*" becomes "x=%2A" and a length of
	// three would leave "x=%". The request declares the length of the body it
	// actually carries, which also keeps a trailing newline the parser would
	// otherwise trim.
	t.Run("a rebuilt form declares its own length", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/s",
			"headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"},{"name":"Content-Length","value":"3"}],
			"postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"x","value":"*"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "x=%2A", body)
		require.Equal(t, strconv.Itoa(len(body)), length)
	})

	t.Run("a text body keeps its trailing newline", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/s",
			"headers":[{"name":"Content-Length","value":"2"}],
			"postData":{"mimeType":"text/plain","text":"A\n"}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "A\n", body)
		require.Equal(t, "2", length)
	})

	t.Run("a chunked capture drops its transfer encoding", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/s",
			"headers":[{"name":"Transfer-Encoding","value":"chunked"}],
			"postData":{"mimeType":"application/json","text":"{\"a\":1}"}},
			"response":{"status":200}}]}}`)
		require.Equal(t, `{"a":1}`, body)
		require.Equal(t, strconv.Itoa(len(body)), length)
	})

	t.Run("a request without a body declares nothing", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/s"},
			"response":{"status":200}}]}}`)
		require.Empty(t, body)
		require.Empty(t, length)
	})
}
