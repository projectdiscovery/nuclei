package component

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestHeaderComponent(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "test-agent")

	header := NewHeader()
	_, err = header.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = header.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		switch v := value.(type) {
		case string:
			values = append(values, v)
		case []string:
			values = append(values, v...)
		}
		return nil
	})

	require.Equal(t, []string{"User-Agent"}, keys, "unexpected keys")
	require.Equal(t, []string{"test-agent"}, values, "unexpected values")

	err = header.SetValue("User-Agent", "new-agent")
	if err != nil {
		t.Fatal(err)
	}

	rebuilt, err := header.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	require.Equal(t, "new-agent", rebuilt.Header.Get("User-Agent"), "unexpected header value")
}

func TestHeaderComponentSkipsIgnored(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	req.Header.Set("User-Agent", "test-agent")
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("X-Custom", "keep")

	header := NewHeader()
	ok, err := header.Parse(req)
	require.NoError(t, err)
	require.True(t, ok)

	var keys []string
	_ = header.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		return nil
	})
	require.ElementsMatch(t, []string{"User-Agent", "X-Custom"}, keys)
}

func TestHeaderRebuildMultiValue(t *testing.T) {
	newReq := func(t *testing.T) *retryablehttp.Request {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		req.Header.Add("X-Multi", "1")
		req.Header.Add("X-Multi", "2")
		req.Header.Set("X-Single", "s")
		return req
	}

	t.Run("fuzzing another header keeps multi values once", func(t *testing.T) {
		req := newReq(t)
		h := NewHeader()
		_, err := h.Parse(req)
		require.NoError(t, err)
		require.NoError(t, h.SetValue("X-Single", "payload"))

		rebuilt, err := h.Rebuild()
		require.NoError(t, err)
		require.Equal(t, []string{"1", "2"}, rebuilt.Header.Values("X-Multi"))
		require.Equal(t, []string{"payload"}, rebuilt.Header.Values("X-Single"))
		require.Equal(t, []string{"1", "2"}, req.Header.Values("X-Multi"), "original request must not change")
	})

	t.Run("fuzzing the multi value header replaces only the last value", func(t *testing.T) {
		h := NewHeader()
		_, err := h.Parse(newReq(t))
		require.NoError(t, err)
		require.NoError(t, h.SetValue("X-Multi", "payload"))

		rebuilt, err := h.Rebuild()
		require.NoError(t, err)
		require.Equal(t, []string{"1", "payload"}, rebuilt.Header.Values("X-Multi"))
	})
}
