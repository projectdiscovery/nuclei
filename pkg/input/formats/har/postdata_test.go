package har

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func bodyOf(t *testing.T, harJSON string) string {
	t.Helper()
	body, _ := bodyAndTypeOf(t, harJSON)
	return body
}

func bodyAndTypeOf(t *testing.T, harJSON string) (string, string) {
	t.Helper()
	var body, contentType string
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		req, err := rr.BuildRequest()
		require.NoError(t, err)
		require.NotNil(t, req.Body, "the request lost its body")
		data, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		body = string(data)
		contentType = req.Header.Get("Content-Type")
		return false
	}, "test.har"))
	return body, contentType
}

func TestHARPostDataParamsBuildTheBody(t *testing.T) {
	t.Run("urlencoded", func(t *testing.T) {
		body := bodyOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/login",
			"headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],
			"postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"user","value":"a b"},{"name":"pw","value":"x&y"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "user=a+b&pw=x%26y", body)
	})

	t.Run("multipart", func(t *testing.T) {
		body := bodyOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/up",
			"headers":[{"name":"Content-Type","value":"multipart/form-data; boundary=XYZ"}],
			"postData":{"mimeType":"multipart/form-data; boundary=XYZ","params":[{"name":"title","value":"hi"},{"name":"f","value":"data","fileName":"a.txt","contentType":"text/plain"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "--XYZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n"+
			"--XYZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\ndata\r\n"+
			"--XYZ--\r\n", body)
	})

	t.Run("text wins over params", func(t *testing.T) {
		body := bodyOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/x",
			"postData":{"mimeType":"application/json","text":"{\"a\":1}","params":[{"name":"ignored","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, `{"a":1}`, body)
	})

	t.Run("multipart keeps an empty filename and escapes line breaks", func(t *testing.T) {
		body := bodyOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/up",
			"headers":[{"name":"Content-Type","value":"multipart/form-data; boundary=XYZ"}],
			"postData":{"mimeType":"multipart/form-data; boundary=XYZ","params":[{"name":"upload","fileName":"","value":""},{"name":"a\r\nb","value":"v","fileName":"x\ny.txt"},{"name":"plain","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "--XYZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"\"\r\n\r\n\r\n"+
			"--XYZ\r\nContent-Disposition: form-data; name=\"a%0D%0Ab\"; filename=\"x%0Ay.txt\"\r\n\r\nv\r\n"+
			"--XYZ\r\nContent-Disposition: form-data; name=\"plain\"\r\n\r\n1\r\n"+
			"--XYZ--\r\n", body)
	})

	t.Run("an explicitly empty text is kept even with params", func(t *testing.T) {
		var a archive
		require.NoError(t, json.Unmarshal([]byte(`{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/x",
			"postData":{"mimeType":"application/json","text":"","params":[{"name":"a","value":"1"}]}}}]}}`), &a))
		body, _ := postBody(a.Log.Entries[0])
		require.Equal(t, "", body)
	})

	t.Run("the Content-Type header wins over postData mimeType", func(t *testing.T) {
		body, contentType := bodyAndTypeOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/x",
			"headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],
			"postData":{"mimeType":"multipart/form-data; boundary=META","params":[{"name":"a","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "a=1", body)
		require.Equal(t, "application/x-www-form-urlencoded", contentType)
	})

	t.Run("a boundary only in postData mimeType is added to the outgoing header", func(t *testing.T) {
		body, contentType := bodyAndTypeOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/up",
			"headers":[{"name":"Content-Type","value":"multipart/form-data"}],
			"postData":{"mimeType":"multipart/form-data; boundary=META","params":[{"name":"a","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "--META\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--META--\r\n", body)
		require.Equal(t, "multipart/form-data; boundary=META", contentType)
	})

	t.Run("a multipart capture with no boundary anywhere gets one in body and header", func(t *testing.T) {
		body, contentType := bodyAndTypeOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/up",
			"postData":{"mimeType":"multipart/form-data","params":[{"name":"a","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "--"+defaultBoundary+"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--"+defaultBoundary+"--\r\n", body)
		require.Equal(t, "multipart/form-data; boundary="+defaultBoundary, contentType)
	})

	t.Run("a missing Content-Type header is added from postData mimeType", func(t *testing.T) {
		body, contentType := bodyAndTypeOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/x",
			"postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"a","value":"1"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "a=1", body)
		require.Equal(t, "application/x-www-form-urlencoded", contentType)
	})
}
