package component

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestURLComponent(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/testpath", nil)
	if err != nil {
		t.Fatal(err)
	}

	urlComponent := NewPath()
	_, err = urlComponent.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = urlComponent.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		values = append(values, value.(string))
		return nil
	})

	require.Equal(t, []string{"1"}, keys, "unexpected keys")
	require.Equal(t, []string{"testpath"}, values, "unexpected values")

	err = urlComponent.SetValue("1", "newpath")
	if err != nil {
		t.Fatal(err)
	}

	rebuilt, err := urlComponent.Rebuild()
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, "/newpath", rebuilt.Path, "unexpected URL path")
	require.Equal(t, "https://example.com/newpath", rebuilt.String(), "unexpected full URL")
}

func TestURLComponent_NestedPaths(t *testing.T) {
	path := NewPath()
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/user/753/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	found, err := path.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected path to be found")
	}

	isSet := false

	_ = path.Iterate(func(key string, value interface{}) error {
		t.Logf("Key: %s, Value: %s", key, value.(string))
		if !isSet && value.(string) == "753" {
			isSet = true
			if setErr := path.SetValue(key, "753'"); setErr != nil {
				t.Fatal(setErr)
			}
		}
		return nil
	})

	newReq, err := path.Rebuild()
	if err != nil {
		t.Fatal(err)
	}
	if newReq.Path != "/user/753'/profile" {
		t.Fatalf("expected path to be '/user/753'/profile', got '%s'", newReq.Path)
	}
}

// TestPathComponent_RebuildDoesNotMutateOriginal verifies that Rebuild()
// does not mutate the original request path, which caused numeric path
// segments to be skipped when fuzzing in single mode (issue #6398).
func TestPathComponent_RebuildDoesNotMutateOriginal(t *testing.T) {
	path := NewPath()
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/user/55/profile", nil)
	require.NoError(t, err)

	found, err := path.Parse(req)
	require.NoError(t, err)
	require.True(t, found)

	// Simulate single-mode fuzzing: fuzz each segment one at a time,
	// rebuilding after each and then resetting.
	segments := map[string]string{}
	_ = path.Iterate(func(key string, value interface{}) error {
		segments[key] = value.(string)
		return nil
	})

	var fuzzedPaths []string
	for key, original := range segments {
		err := path.SetValue(key, original+"%20FUZZED")
		require.NoError(t, err)

		rebuilt, err := path.Rebuild()
		require.NoError(t, err)
		fuzzedPaths = append(fuzzedPaths, rebuilt.Path)

		// Reset value back to original
		err = path.SetValue(key, original)
		require.NoError(t, err)
	}

	// All three segments must have been fuzzed
	require.Len(t, fuzzedPaths, 3, "expected 3 fuzzed paths for 3 segments")

	// Verify that each segment was individually fuzzed
	require.Contains(t, fuzzedPaths, "/user FUZZED/55/profile")
	require.Contains(t, fuzzedPaths, "/user/55 FUZZED/profile")
	require.Contains(t, fuzzedPaths, "/user/55/profile FUZZED")
}

func TestPathComponent_SQLInjection(t *testing.T) {
	path := NewPath()
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/user/55/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	found, err := path.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected path to be found")
	}

	t.Logf("Original path: %s", req.Path)

	// Let's see what path segments are available for fuzzing
	err = path.Iterate(func(key string, value interface{}) error {
		t.Logf("Key: %s, Value: %s", key, value.(string))

		// Try fuzzing the "55" segment specifically (which should be key "2")
		if value.(string) == "55" {
			if setErr := path.SetValue(key, "55 OR True"); setErr != nil {
				t.Fatal(setErr)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	newReq, err := path.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("Modified path: %s", newReq.Path)

	// Now with PathEncode, spaces are preserved correctly for SQL injection
	if newReq.Path != "/user/55 OR True/profile" {
		t.Fatalf("expected path to be '/user/55 OR True/profile', got '%s'", newReq.Path)
	}

	// Let's also test what the actual URL looks like
	t.Logf("Full URL: %s", newReq.String())
}

func TestURLComponent_ReservedCharactersStayInPath(t *testing.T) {
	tests := []struct {
		name               string
		rawURL             string
		targetSegment      string
		payload            string
		expectedRequestURI string
	}{
		{
			name:               "encoded question mark in another segment",
			rawURL:             "https://example.com/search/what%3Fx/1?q=1",
			targetSegment:      "1",
			payload:            "2",
			expectedRequestURI: "/search/what%3Fx/2?q=1",
		},
		{
			name:               "encoded hash in another segment",
			rawURL:             "https://example.com/tag/c%23/1",
			targetSegment:      "1",
			payload:            "2",
			expectedRequestURI: "/tag/c%23/2",
		},
		{
			name:               "encoded slash stays one segment",
			rawURL:             "https://example.com/files/a%2Fb/x",
			targetSegment:      "x",
			payload:            "y",
			expectedRequestURI: "/files/a%2Fb/y",
		},
		{
			name:               "payload with hash",
			rawURL:             "https://example.com/user/1?q=1",
			targetSegment:      "1",
			payload:            "1' OR 1=1#",
			expectedRequestURI: "/user/1'%20OR%201=1%23?q=1",
		},
		{
			name:               "payload with question mark",
			rawURL:             "https://example.com/user/1",
			targetSegment:      "1",
			payload:            "x?y=z",
			expectedRequestURI: "/user/x%3Fy=z",
		},
		{
			name:               "already-encoded payload",
			rawURL:             "https://example.com/a/b/c",
			targetSegment:      "b",
			payload:            "%2e%2e%2f",
			expectedRequestURI: "/a/%2e%2e%2f/c",
		},
		{
			name:               "special chars and invalid percent keep adjacent encoded slash",
			rawURL:             "https://example.com/files/a%2Fb/1?x=1&y=2",
			targetSegment:      "1",
			payload:            `val"<tag>100%%ZZ`,
			expectedRequestURI: "/files/a%2Fb/val%22%3Ctag%3E100%25%25ZZ?x=1&y=2",
		},
		{
			name:               "trailing slash and query preserved",
			rawURL:             "https://example.com/api/v1/items/?x=1&y=2",
			targetSegment:      "items",
			payload:            "a%3Fb%23c",
			expectedRequestURI: "/api/v1/a%3Fb%23c/?x=1&y=2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := retryablehttp.NewRequest(http.MethodGet, tt.rawURL, nil)
			require.NoError(t, err)

			p := NewPath()
			found, err := p.Parse(req)
			require.NoError(t, err)
			require.True(t, found)

			matched := false
			err = p.Iterate(func(key string, value interface{}) error {
				if value.(string) == tt.targetSegment {
					matched = true
					return p.SetValue(key, tt.payload)
				}
				return nil
			})
			require.NoError(t, err)
			require.True(t, matched, "expected segment %q to be found", tt.targetSegment)

			rebuilt, err := p.Rebuild()
			require.NoError(t, err)
			require.Equal(t, tt.expectedRequestURI, rebuilt.Request.URL.RequestURI())

			dump, err := rebuilt.Dump()
			require.NoError(t, err)
			require.Contains(t, string(dump), "GET "+tt.expectedRequestURI+" HTTP/1.1\r\n")
		})
	}
}

func TestURLComponent_EncodedSlashSegmentIndexingAndReset(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/files/a%2Fb/x?x=1&y=2#frag", nil)
	require.NoError(t, err)

	p := NewPath()
	found, err := p.Parse(req)
	require.NoError(t, err)
	require.True(t, found)

	segments := make(map[string]string)
	err = p.Iterate(func(key string, value interface{}) error {
		segments[key] = value.(string)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"1": "files",
		"2": "a%2Fb",
		"3": "x",
	}, segments)

	// Simulate single-mode fuzzing across all segments with reset.
	require.NoError(t, p.SetValue("2", "probe?a#b"))
	rebuilt1, err := p.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/files/probe%3Fa%23b/x?x=1&y=2", rebuilt1.Request.URL.RequestURI())
	require.Equal(t, "frag", rebuilt1.Fragment)

	// Reset segment 2 back to its iterated value, then fuzz segment 3.
	require.NoError(t, p.SetValue("2", segments["2"]))
	require.NoError(t, p.SetValue("3", "y"))
	rebuilt2, err := p.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/files/a%2Fb/y?x=1&y=2", rebuilt2.Request.URL.RequestURI())
	require.Equal(t, "frag", rebuilt2.Fragment)

	t.Run("bracketed segment preserves original encoding on reset", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			rawURL      string
			wantSegment string
			wantURI     string
		}{
			{
				name:        "literal brackets",
				rawURL:      "https://example.com/items[0]/view",
				wantSegment: "items[0]",
				wantURI:     "/items[0]/payload",
			},
			{
				name:        "percent-encoded brackets",
				rawURL:      "https://example.com/items%5B0%5D/view",
				wantSegment: "items%5B0%5D",
				wantURI:     "/items%5B0%5D/payload",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req, err := retryablehttp.NewRequest(http.MethodGet, tc.rawURL, nil)
				require.NoError(t, err)

				p := NewPath()
				found, err := p.Parse(req)
				require.NoError(t, err)
				require.True(t, found)

				segs := make(map[string]string)
				require.NoError(t, p.Iterate(func(key string, value interface{}) error {
					segs[key] = value.(string)
					return nil
				}))
				require.Equal(t, map[string]string{"1": tc.wantSegment, "2": "view"}, segs)

				// Fuzz segment 1, reset it back to its original value, then fuzz segment 2.
				require.NoError(t, p.SetValue("1", "probe"))
				require.NoError(t, p.SetValue("1", segs["1"]))
				require.NoError(t, p.SetValue("2", "payload"))

				rebuilt, err := p.Rebuild()
				require.NoError(t, err)
				require.Equal(t, tc.wantURI, rebuilt.Request.URL.RequestURI())

				dump, err := rebuilt.Dump()
				require.NoError(t, err)
				require.Contains(t, string(dump), "GET "+tc.wantURI+" HTTP/1.1\r\n")
			})
		}
	})
}

func TestURLComponent_EdgeCasePaths(t *testing.T) {
	t.Run("root path", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)

		p := NewPath()
		found, err := p.Parse(req)
		require.NoError(t, err)
		require.True(t, found)

		rebuilt, err := p.Rebuild()
		require.NoError(t, err)
		require.Equal(t, "/", rebuilt.Request.URL.RequestURI())
	})

	t.Run("double slash preserved", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/a//b", nil)
		require.NoError(t, err)

		p := NewPath()
		_, err = p.Parse(req)
		require.NoError(t, err)
		require.NoError(t, p.SetValue("2", "c?d"))

		rebuilt, err := p.Rebuild()
		require.NoError(t, err)
		require.Equal(t, "/a//c%3Fd", rebuilt.Request.URL.RequestURI())
	})

	t.Run("unicode payload and unsafe parsed base request", func(t *testing.T) {
		parsed, err := urlutil.ParseAbsoluteURL("https://example.com/files/a%2Fb/item?k=v", true)
		require.NoError(t, err)
		req, err := retryablehttp.NewRequestFromURL(http.MethodGet, parsed, nil)
		require.NoError(t, err)

		p := NewPath()
		_, err = p.Parse(req)
		require.NoError(t, err)
		require.NoError(t, p.SetValue("3", "café?x#y"))

		rebuilt, err := p.Rebuild()
		require.NoError(t, err)
		require.Equal(t, "/files/a%2Fb/caf%C3%A9%3Fx%23y?k=v", rebuilt.Request.URL.RequestURI())
	})
}

func TestURLComponent_RebuiltStringKeepsEscapes(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/user/1?q=1", nil)
	require.NoError(t, err)

	p := NewPath()
	_, err = p.Parse(req)
	require.NoError(t, err)
	require.NoError(t, p.SetValue("2", "x?y"))

	rebuilt, err := p.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "https://example.com/user/x%3Fy?q=1", rebuilt.String())
}

func TestURLComponent_RawRequestKeepsEscapes(t *testing.T) {
	for _, target := range []string{
		"/a%2Fb/c%2520d/item?k=v",
		"http://example.com/a%2Fb/c%2520d/item?k=v",
	} {
		t.Run(target, func(t *testing.T) {
			rr, err := types.ParseRawRequest("GET " + target + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
			require.NoError(t, err)
			req, err := rr.BuildRequest()
			require.NoError(t, err)

			p := NewPath()
			_, err = p.Parse(req)
			require.NoError(t, err)

			segments := map[string]string{}
			_ = p.Iterate(func(key string, value interface{}) error {
				segments[key] = value.(string)
				return nil
			})
			require.Equal(t, map[string]string{"1": "a%2Fb", "2": "c%2520d", "3": "item"}, segments)

			require.NoError(t, p.SetValue("3", "x"))
			rebuilt, err := p.Rebuild()
			require.NoError(t, err)
			require.Equal(t, "/a%2Fb/c%2520d/x", rebuilt.Request.URL.EscapedPath())
			require.Equal(t, "/a%2Fb/c%2520d/x?k=v", rebuilt.Request.URL.RequestURI())
			dump, err := rebuilt.Dump()
			require.NoError(t, err)
			require.Contains(t, string(dump), "GET /a%2Fb/c%2520d/x?k=v HTTP/1.1\r\n")

			// Parsing the rebuilt request again keeps the same segments.
			again := NewPath()
			_, err = again.Parse(rebuilt)
			require.NoError(t, err)
			require.NoError(t, again.SetValue("1", segments["1"]))
			rebuilt2, err := again.Rebuild()
			require.NoError(t, err)
			dump, err = rebuilt2.Dump()
			require.NoError(t, err)
			require.Contains(t, string(dump), "GET /a%2Fb/c%2520d/x?k=v HTTP/1.1\r\n")
		})
	}
}

func TestURLComponent_RawRequestSiblingEscapesUnchanged(t *testing.T) {
	for _, target := range []string{
		"/a%20b/c%2520d/item?k=v",
		"http://example.com/a%20b/c%2520d/item?k=v",
	} {
		t.Run(target, func(t *testing.T) {
			rr, err := types.ParseRawRequest("GET " + target + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
			require.NoError(t, err)
			req, err := rr.BuildRequest()
			require.NoError(t, err)

			p := NewPath()
			_, err = p.Parse(req)
			require.NoError(t, err)

			segments := map[string]string{}
			_ = p.Iterate(func(key string, value interface{}) error {
				segments[key] = value.(string)
				return nil
			})
			require.Equal(t, map[string]string{"1": "a%20b", "2": "c%2520d", "3": "item"}, segments)

			require.NoError(t, p.SetValue("3", "x"))
			rebuilt, err := p.Rebuild()
			require.NoError(t, err)
			require.Equal(t, "/a%20b/c%2520d/x?k=v", rebuilt.Request.URL.RequestURI())
			dump, err := rebuilt.Dump()
			require.NoError(t, err)
			require.Contains(t, string(dump), "GET /a%20b/c%2520d/x?k=v HTTP/1.1\r\n")
		})
	}
}

func TestIsValidPercentEscape(t *testing.T) {
	tests := []struct {
		s    string
		i    int
		want bool
	}{
		{s: "%20", i: 0, want: true},
		{s: "a%2Fb", i: 1, want: true},
		{s: "a%2fb", i: 1, want: true},
		{s: "%2", i: 0, want: false},
		{s: "%", i: 0, want: false},
		{s: "%ZZ", i: 0, want: false},
		{s: "%2G", i: 0, want: false},
		{s: "abc", i: 0, want: false},
		{s: "%20", i: -1, want: false},
		{s: "%20", i: 3, want: false},
		{s: "", i: 0, want: false},
	}
	for _, tc := range tests {
		require.Equal(t, tc.want, IsValidPercentEscape(tc.s, tc.i), "IsValidPercentEscape(%q, %d)", tc.s, tc.i)
	}
}

func TestPathComponent_NamedPathParams(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/books/v1/bookTitle77", nil)
	require.NoError(t, err)

	pathComp := NewPath()
	pathComp.SetPathParams(map[string]string{"3": "book_title"})
	found, err := pathComp.Parse(req)
	require.NoError(t, err)
	require.True(t, found)

	got := make(map[string]string)
	require.NoError(t, pathComp.Iterate(func(key string, value interface{}) error {
		got[key] = value.(string)
		return nil
	}))
	require.Equal(t, map[string]string{
		"1":          "books",
		"2":          "v1",
		"book_title": "bookTitle77",
	}, got)

	cloned := pathComp.Clone()
	require.NoError(t, cloned.SetValue("book_title", "other_book"))

	rebuilt, err := cloned.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/books/v1/other_book", rebuilt.Path)

	// Resetting restores the original path segment.
	require.NoError(t, cloned.SetValue("book_title", "bookTitle77"))
	restored, err := cloned.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/books/v1/bookTitle77", restored.Path)
}

func TestPathComponent_NumericNamedPathParamDoesNotClobberSegment(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/books/42", nil)
	require.NoError(t, err)

	pathComp := NewPath()
	// Segment 2 has an explicit parameter literally named "1", colliding with
	// segment 1's default positional key. It must not hide segment 1.
	pathComp.SetPathParams(map[string]string{"2": "1"})
	found, err := pathComp.Parse(req)
	require.NoError(t, err)
	require.True(t, found)

	require.NoError(t, pathComp.SetValue("1", "X"))
	rebuilt, err := pathComp.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/X/42", rebuilt.Path)

	require.NoError(t, pathComp.SetValue("2", "Y"))
	rebuilt, err = pathComp.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "/X/Y", rebuilt.Path)
}

func TestPathRebuildPreservesShape(t *testing.T) {
	tests := []struct {
		name, in, key, payload, want string
	}{
		{"trailing slash", "http://example.com/api/users/?q=1", "2", "zzz", "/api/zzz/"},
		{"trailing slash first segment", "http://example.com/api/users/", "1", "zzz", "/zzz/users/"},
		{"double slash", "http://example.com/a//b", "2", "zzz", "/a//zzz"},
		{"no trailing slash", "http://example.com/a/b", "2", "zzz", "/a/zzz"},
		{"root", "http://example.com/", "", "", "/"},
		{"encoded payload keeps trailing slash", "http://example.com/a/b/", "2", "x y", "/a/x y/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := retryablehttp.NewRequest(http.MethodGet, tt.in, nil)
			require.NoError(t, err)

			c := NewPath()
			_, err = c.Parse(req)
			require.NoError(t, err)
			if tt.key != "" {
				require.NoError(t, c.SetValue(tt.key, tt.payload))
			}
			rebuilt, err := c.Rebuild()
			require.NoError(t, err)
			require.Equal(t, tt.want, rebuilt.Path)
			require.Equal(t, req.RawQuery, rebuilt.RawQuery)
		})
	}
}
