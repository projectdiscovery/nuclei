package httpclientpool

import (
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/tlsverify"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
	"github.com/stretchr/testify/require"
)

func newSharingTransport(base http.RoundTripper) *sharingTransport {
	return &sharingTransport{base: base, shared: &sharedResponses{entries: make(map[string]*sharedEntry), order: list.New(), maxBytes: sharedResponsesMaxBytes}}
}

func sharedGet(t *testing.T, transport http.RoundTripper, method, url, templateID string, header http.Header) string {
	t.Helper()
	ctx := context.Background()
	if templateID != "" {
		ctx = WithSharedResponse(ctx, templateID)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	require.NoError(t, err)
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(body)
}

// sharedGetPickedUserAgent sends a GET whose User-Agent nuclei picked, the way
// build_request marks it, so the key leaves that value out.
func sharedGetPickedUserAgent(t *testing.T, transport http.RoundTripper, url, templateID, picked string) string {
	t.Helper()
	ctx := WithPickedUserAgent(WithSharedResponse(context.Background(), templateID), picked)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header["User-Agent"] = []string{picked}
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(body)
}

func TestSharedResponsesSendEachRequestOncePerScan(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		_, _ = io.WriteString(w, r.URL.Path+strings.Repeat("!", int(n)))
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	first := sharedGet(t, transport, http.MethodGet, server.URL+"/a", "one", nil)
	require.Equal(t, first, sharedGet(t, transport, http.MethodGet, server.URL+"/a", "two", nil), "another template gets the stored response")
	require.EqualValues(t, 1, hits.Load())

	// nuclei builds a GET with an empty body
	empty, err := retryablehttp.NewRequestWithContext(WithSharedResponse(context.Background(), "four"), http.MethodGet, server.URL+"/a", strings.NewReader(""))
	require.NoError(t, err)
	resp, err := transport.RoundTrip(empty.Request)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.EqualValues(t, 1, hits.Load(), "an empty body is no body")

	sharedGet(t, transport, http.MethodGet, server.URL+"/a", "one", nil)
	require.EqualValues(t, 2, hits.Load(), "a template repeating its own request sends it")

	sharedGet(t, transport, http.MethodGet, server.URL+"/a", "", nil)
	require.EqualValues(t, 3, hits.Load(), "an unmarked request is always sent")

	sharedGet(t, transport, http.MethodGet, server.URL+"/a", "three", http.Header{"Cookie": {"session=1"}})
	require.EqualValues(t, 4, hits.Load(), "other cookies make another request")

	sharedGetPickedUserAgent(t, transport, server.URL+"/b", "one", useragent.UserAgents[0].Raw)
	sharedGetPickedUserAgent(t, transport, server.URL+"/b", "two", useragent.UserAgents[1].Raw)
	require.EqualValues(t, 5, hits.Load(), "a User-Agent nuclei picked at random is not part of the request")
	sharedGet(t, transport, http.MethodGet, server.URL+"/b", "three", http.Header{"User-Agent": {"custom-scanner"}})
	require.EqualValues(t, 6, hits.Load(), "one a template sets is")

	for range 2 {
		// A new request each time. Clone shares the body, so a second clone
		// of one request can send ContentLength with an already-read body.
		req, err := http.NewRequestWithContext(WithSharedResponse(context.Background(), "one"), http.MethodPost, server.URL+"/a", strings.NewReader("x"))
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}
	require.EqualValues(t, 8, hits.Load(), "a request with a body is always sent")
}

func TestSharedResponsesReleaseTheConnection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer server.Close()

	var released atomic.Bool
	var dialer net.Dialer
	base := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if tcp, ok := conn.(*net.TCPConn); ok {
			runtime.AddCleanup(tcp, func(struct{}) { released.Store(true) }, struct{}{})
		}
		return conn, err
	}}
	transport := newSharingTransport(base)

	require.Equal(t, "/a", sharedGet(t, transport, http.MethodGet, server.URL+"/a", "one", nil))
	require.Len(t, transport.shared.entries, 1)
	require.Eventually(t, func() bool {
		runtime.GC()
		return released.Load()
	}, 5*time.Second, 10*time.Millisecond, "the stored response keeps the closed connection it came from")
	require.Equal(t, "/a", sharedGet(t, transport, http.MethodGet, server.URL+"/a", "two", nil), "the entry is still served")
}

func TestSharedResponsesWaitForTheRequestInFlight(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		_, _ = io.WriteString(w, "slow")
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	var wg sync.WaitGroup
	bodies := make([]string, 5)
	for i := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bodies[i] = sharedGet(t, transport, http.MethodGet, server.URL, "template-"+string(rune('a'+i)), nil)
		}()
	}
	require.Eventually(t, func() bool { return hits.Load() > 0 }, 5*time.Second, time.Millisecond)
	close(release)
	wg.Wait()
	require.EqualValues(t, 1, hits.Load())
	require.Equal(t, []string{"slow", "slow", "slow", "slow", "slow"}, bodies)
}

func TestSharedResponsesSendLargeBodiesEachTime(t *testing.T) {
	var hits atomic.Int32
	large := strings.Repeat("x", sharedResponseMaxBody+10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, large)
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	require.Equal(t, large, sharedGet(t, transport, http.MethodGet, server.URL, "one", nil), "the whole body still arrives")
	require.Equal(t, large, sharedGet(t, transport, http.MethodGet, server.URL, "two", nil))
	require.EqualValues(t, 2, hits.Load())
}

type failOnce struct {
	failed atomic.Bool
	base   http.RoundTripper
}

func (f *failOnce) RoundTrip(req *http.Request) (*http.Response, error) {
	if f.failed.CompareAndSwap(false, true) {
		return nil, errors.New("connection reset")
	}
	return f.base.RoundTrip(req)
}

func TestSharedResponsesDoNotKeepFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	transport := newSharingTransport(&failOnce{base: http.DefaultTransport})

	req, err := http.NewRequestWithContext(WithSharedResponse(context.Background(), "one"), http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	_, err = transport.RoundTrip(req)
	require.Error(t, err)
	require.Equal(t, "ok", sharedGet(t, transport, http.MethodGet, server.URL, "two", nil), "the next template sends it again")
}

func TestSharedResponsesStartEmptyEachScan(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	opts := newTestOptions(t, "test-shared-responses-reset")
	transport := &sharingTransport{base: http.DefaultTransport, shared: getSharedResponses(opts)}

	sharedGet(t, transport, http.MethodGet, server.URL, "one", nil)
	sharedGet(t, transport, http.MethodGet, server.URL, "two", nil)
	require.EqualValues(t, 1, hits.Load())

	// an SDK engine runs its next scan on the same execution
	ResetSharedResponses(opts)
	sharedGet(t, transport, http.MethodGet, server.URL, "two", nil)
	require.EqualValues(t, 2, hits.Load(), "a new scan does not see the responses of the last one")
}

func TestSharedResponsesCapCountsBodylessResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)
	transport.shared.maxBytes = 20 * sharedEntryOverhead

	for i := range 40 {
		sharedGet(t, transport, http.MethodHead, fmt.Sprintf("%s/%d", server.URL, i), "one", nil)
	}
	require.LessOrEqual(t, transport.shared.bytes, transport.shared.maxBytes)
	require.Less(t, len(transport.shared.entries), 20, "HEAD responses are evicted too")
}

func TestSharedResponsesKeepHeadContentLength(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "1234")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	length := func(templateID string) int64 {
		t.Helper()
		req, err := http.NewRequestWithContext(WithSharedResponse(context.Background(), templateID), http.MethodHead, server.URL, nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp.ContentLength
	}

	require.Equal(t, int64(1234), length("one"))
	require.Equal(t, int64(1234), length("two"), "a reused HEAD keeps the length the server advertised")
	require.EqualValues(t, 1, hits.Load())
}

func TestSharedResponsesDoNotKeepRefusals(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.Error(w, "no", status)
			}))
			defer server.Close()
			transport := newSharingTransport(http.DefaultTransport)

			sharedGet(t, transport, http.MethodGet, server.URL, "one", nil)
			sharedGet(t, transport, http.MethodGet, server.URL, "two", nil)
			require.EqualValues(t, 2, hits.Load())
		})
	}
}

func TestSharedResponsesKeepNotFound(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	sharedGet(t, transport, http.MethodGet, server.URL, "one", nil)
	sharedGet(t, transport, http.MethodGet, server.URL, "two", nil)
	require.EqualValues(t, 1, hits.Load())
}

// shortBody yields a prefix and then ErrUnexpectedEOF, which is what a
// response with a Content-Length longer than its body looks like.
type shortBody struct {
	prefix []byte
	sent   bool
}

func (s *shortBody) Read(p []byte) (int, error) {
	if !s.sent {
		s.sent = true
		n := copy(p, s.prefix)
		return n, io.ErrUnexpectedEOF
	}
	return 0, io.ErrUnexpectedEOF
}

func (s *shortBody) Close() error { return nil }

type countingTransport struct {
	hits atomic.Int32
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.hits.Add(1)
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Length": {"50000"}},
		ContentLength: 50000,
		Body:          &shortBody{prefix: []byte("fourteen bytes")},
		Request:       req,
	}, nil
}

func TestSharedResponsesDoNotKeepShortReads(t *testing.T) {
	base := &countingTransport{}
	transport := newSharingTransport(base)

	send := func(templateID string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(WithSharedResponse(context.Background(), templateID), http.MethodGet, "http://example.com", nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		return resp
	}

	first := send("one")
	body, err := io.ReadAll(first.Body)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Equal(t, "fourteen bytes", string(body))
	require.Equal(t, int64(50000), first.ContentLength)
	_ = first.Body.Close()

	second := send("two")
	_ = second.Body.Close()
	require.EqualValues(t, 2, base.hits.Load(), "a short read is not reused")
}

// Reporting clients send tokens, so tlsverify must reach the scan transport
// under the sharing wrapper and turn certificate verification on.
func TestSharingTransportUnwrapsForTLSVerification(t *testing.T) {
	base := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	wrapped := newSharingTransport(&connTrackingTransport{base: base})

	got, ok := tlsverify.Client(&http.Client{Transport: wrapped}).Transport.(*http.Transport)
	require.True(t, ok, "tlsverify did not reach the scan transport under the sharing wrapper")
	require.False(t, got.TLSClientConfig.InsecureSkipVerify)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSharedResponsesIsolateDialIPAndSNI(t *testing.T) {
	var hits atomic.Int32
	transport := newSharingTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := hits.Add(1)
		sni, _ := req.Context().Value(fastdialer.SniName).(string)
		body := fmt.Sprintf("hit=%d;sni=%s", n, sni)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"text/plain"}},
			ContentLength: int64(len(body)),
			Body:          io.NopCloser(strings.NewReader(body)),
			Request:       req,
		}, nil
	}))

	do := func(ctx context.Context, rawURL, tplID string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(WithSharedResponse(ctx, tplID), http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(b)
	}

	ctxIP1 := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "198.51.100.1"})
	ctxIP2 := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "198.51.100.2"})
	ctxIP1Upper := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://PINNED.TEST.", CustomIP: "198.51.100.1"})
	ctxIP1Mapped := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "::ffff:198.51.100.1"})

	// distinct CustomIPs and unpinned requests must not share cached responses
	b1 := do(ctxIP1, "https://pinned.test/", "tpl-a")
	b2 := do(ctxIP2, "https://pinned.test/", "tpl-b")
	bUnpinned := do(context.Background(), "https://pinned.test/", "tpl-c")
	require.EqualValues(t, 3, hits.Load())
	require.NotEqual(t, b1, b2)
	require.NotEqual(t, b1, bUnpinned)

	// equivalent host case/trailing dot and IPv4-mapped IPv6 canonicalize together
	require.Equal(t, b1, do(ctxIP1Upper, "https://pinned.test/", "tpl-d"))
	require.Equal(t, b1, do(ctxIP1Mapped, "https://pinned.test/", "tpl-d2"))
	require.EqualValues(t, 3, hits.Load())

	// fastdialer.IP overrides CustomIP, including explicit empty string (matches fastdialer.pinnedIP)
	bDirect := do(context.WithValue(ctxIP1, fastdialer.IP, "203.0.113.9"), "https://pinned.test/", "tpl-e")
	require.EqualValues(t, 4, hits.Load())
	require.NotEqual(t, b1, bDirect)
	require.Equal(t, bUnpinned, do(context.WithValue(ctxIP1, fastdialer.IP, ""), "https://pinned.test/", "tpl-e2"))
	require.EqualValues(t, 4, hits.Load())

	// redirect targets on another host do not inherit pinned.test's CustomIP
	bOther := do(ctxIP1, "https://other.test/", "tpl-f")
	require.Equal(t, bOther, do(context.Background(), "https://other.test/", "tpl-g"))
	require.EqualValues(t, 5, hits.Load())

	// @tls-sni keys by the exact SNI sent on the wire and combines cleanly with CustomIP
	bNoSNI := do(context.Background(), "https://sni.test/", "tpl-sni-1")
	bSNIA := do(context.WithValue(context.Background(), fastdialer.SniName, "vhost-a.test"), "https://sni.test/", "tpl-sni-2")
	bSNIAUpper := do(context.WithValue(context.Background(), fastdialer.SniName, "VHost-A.test."), "https://sni.test/", "tpl-sni-3")
	bSNIEmpty := do(context.WithValue(context.Background(), fastdialer.SniName, ""), "https://sni.test/", "tpl-sni-4")
	bSNIPinned := do(context.WithValue(ctxIP1, fastdialer.SniName, "vhost-a.test"), "https://pinned.test/", "tpl-sni-5")
	require.EqualValues(t, 10, hits.Load())
	require.Equal(t, "hit=6;sni=", bNoSNI)
	require.Equal(t, "hit=7;sni=vhost-a.test", bSNIA)
	require.Equal(t, "hit=8;sni=VHost-A.test.", bSNIAUpper)
	require.NotEqual(t, bNoSNI, bSNIEmpty)
	require.NotEqual(t, b1, bSNIPinned)

	// identical exact SNI still shares across templates
	require.Equal(t, bSNIA, do(context.WithValue(context.Background(), fastdialer.SniName, "vhost-a.test"), "https://sni.test/", "tpl-sni-6"))
	require.EqualValues(t, 10, hits.Load())
}

// TestSharedResponsesKeepDistinctExplicitUserAgents pins a reuse decision that
// costs a result: two templates that set different User-Agent values taken
// from nuclei's own list send different bytes, so the second one must not be
// handed the first one's response.
func TestSharedResponsesKeepDistinctExplicitUserAgents(t *testing.T) {
	require.GreaterOrEqual(t, len(useragent.UserAgents), 2)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ua:"+r.UserAgent())
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	first := sharedGet(t, transport, http.MethodGet, server.URL+"/a", "one", http.Header{"User-Agent": {useragent.UserAgents[0].Raw}})
	second := sharedGet(t, transport, http.MethodGet, server.URL+"/a", "two", http.Header{"User-Agent": {useragent.UserAgents[1].Raw}})

	require.Equal(t, "ua:"+useragent.UserAgents[0].Raw, first)
	require.Equal(t, "ua:"+useragent.UserAgents[1].Raw, second)
	require.Equal(t, int32(2), hits.Load(), "each distinct User-Agent has to reach the server")
}

// TestSharedResponsesKeepAReplacedPickedUserAgent covers the marker being
// stale: a custom header or a payload can replace the User-Agent nuclei
// picked, and the value that goes on the wire is the template's, so two
// different replacements must not share a response.
func TestSharedResponsesKeepAReplacedPickedUserAgent(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ua:"+r.UserAgent())
	}))
	defer server.Close()
	transport := newSharingTransport(http.DefaultTransport)

	picked := useragent.UserAgents[0].Raw
	send := func(templateID, value string) string {
		ctx := WithPickedUserAgent(WithSharedResponse(context.Background(), templateID), picked)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/a", nil)
		require.NoError(t, err)
		req.Header["User-Agent"] = []string{value}
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(body)
	}

	require.Equal(t, "ua:"+picked+" myprop/one", send("one", picked+" myprop/one"))
	require.Equal(t, "ua:"+picked+" myprop/two", send("two", picked+" myprop/two"))
	require.Equal(t, int32(2), hits.Load(), "a replaced pick is the template's User-Agent")
}
