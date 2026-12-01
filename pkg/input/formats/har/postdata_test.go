package har

import (
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func bodyOf(t *testing.T, harJSON string) string {
	t.Helper()
	var body string
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		req, err := rr.BuildRequest()
		require.NoError(t, err)
		require.NotNil(t, req.Body, "the request lost its body")
		data, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		body = string(data)
		return false
	}, "test.har"))
	return body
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
			"--XYZ--", body)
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
			"--XYZ--", body)
	})
}
