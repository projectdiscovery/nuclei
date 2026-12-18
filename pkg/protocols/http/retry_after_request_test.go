package http

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpcache"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

type retryMarkerKey struct{}

func normalRetryAfterRequest(id, method string) *Request {
	request := &Request{
		ID:         id,
		Path:       []string{"{{BaseURL}}/"},
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	if method == http.MethodPost {
		request.Method = HTTPMethodTypeHolder{MethodType: HTTPPost}
		request.Body = "user=root&a"
	}
	return request
}

func fakeRetryableClient(t *testing.T, retries int, transport http.RoundTripper) *retryablehttp.Client {
	options := retryablehttp.DefaultOptionsSingle
	options.NoAdjustTimeout = true
	options.RetryMax = retries
	options.Timeout = 2 * time.Second
	options.Backoff = func(time.Duration, time.Duration, int, *http.Response) time.Duration { return 0 }
	options.CheckRetry = retryablehttp.HostSprayRetryPolicy()
	return retryablehttp.NewWithHTTPClient(&http.Client{Transport: transport}, options)
}

func runNormalRetryAfterRequest(t *testing.T, request *Request, retries int, target string, transport http.RoundTripper, governor *hostbackoff.Governor) (*generatedRequest, *contextargs.Context, *Request) {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = retries
	options.RateLimit = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(context.Background(), target)
	input.CookieJar = nil
	generated, err := generator.Make(context.Background(), input, inputData, payloads, map[string]interface{}{})
	require.NoError(t, err)
	require.NotNil(t, generated.request)
	generated.request.WithContext(context.WithValue(generated.request.Context(), retryMarkerKey{}, "keep"))

	clientKey := request.connConfiguration.Hash() + ":" + generated.request.URL.Host
	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	require.NotNil(t, dialers)
	_, err = dialers.HTTPClientPool.GetOrCreateClient(clientKey, "test-transport",
		func() (http.RoundTripper, error) { return transport, nil },
		func(rt http.RoundTripper) (*retryablehttp.Client, error) {
			return fakeRetryableClient(t, retries, rt), nil
		})
	require.NoError(t, err)
	return generated, input, request
}

func executeRetryAfterRequest(t *testing.T, request *Request, input *contextargs.Context, generated *generatedRequest) bool {
	t.Helper()
	matched := false
	err := request.executeRequest(input, generated, make(output.InternalEvent), false, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
		}
	}, 0)
	require.NoError(t, err)
	return matched
}

func TestNormalRequestResendsAfterRetryAfter(t *testing.T) {
	request := normalRetryAfterRequest("normal-retry-after", "")
	var mu sync.Mutex
	var retryValues []any
	hits := 0
	transport := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		hits++
		hit := hits
		retryValues = append(retryValues, req.Context().Value(retryablehttp.RETRY_MAX))
		mu.Unlock()
		if hit == 1 {
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		}
		resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
		resp.Request = req
		return resp, nil
	})

	generated, input, request := runNormalRetryAfterRequest(t, request, 2, "http://normal-retry.test", transport, nil)
	require.True(t, executeRetryAfterRequest(t, request, input, generated))

	mu.Lock()
	require.Equal(t, 2, hits)
	require.Equal(t, []any{2, 1}, retryValues, "each attempt sends the retries still left")
	mu.Unlock()
	require.Equal(t, "keep", generated.request.Context().Value(retryMarkerKey{}))
	require.Nil(t, generated.request.Context().Value(retryablehttp.RETRY_MAX), "the retry budget is not left on the request context")
}

func TestNormalRequestResendRewindsBody(t *testing.T) {
	request := normalRetryAfterRequest("normal-rewind-body", http.MethodPost)
	var mu sync.Mutex
	var bodies []string
	hits := 0
	transport := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		mu.Lock()
		hits++
		hit := hits
		bodies = append(bodies, string(body))
		mu.Unlock()
		if hit == 1 {
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		}
		resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
		resp.Request = req
		return resp, nil
	})

	generated, input, request := runNormalRetryAfterRequest(t, request, 1, "http://normal-body-retry.test", transport, nil)
	require.True(t, executeRetryAfterRequest(t, request, input, generated))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, hits)
	require.Equal(t, []string{"user=root&a", "user=root&a"}, bodies, "the resend sends the whole payload again")
}

func TestNormalRequestResendBypassesHTTPCache(t *testing.T) {
	request := normalRetryAfterRequest("normal-cache-bypass", "")
	hits := 0
	origin := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		hits++
		if hits == 1 {
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Header.Set("Cache-Control", "max-age=60")
			resp.Request = req
			return resp, nil
		}
		resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
		resp.Request = req
		return resp, nil
	})
	transport := httpcache.NewTransportWrapper()(origin)

	generated, input, request := runNormalRetryAfterRequest(t, request, 1, "http://normal-cache-retry.test", transport, nil)
	require.True(t, executeRetryAfterRequest(t, request, input, generated))
	require.Equal(t, 2, hits, "the resend reaches the origin instead of the cached refusal")
}

func TestNormalRequestSharesBudgetWithInnerRetries(t *testing.T) {
	request := normalRetryAfterRequest("normal-shared-budget", "")
	hits := 0
	transport := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		hits++
		if hits == 1 {
			return nil, fmt.Errorf("connection reset")
		}
		if hits == 2 {
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		}
		resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
		resp.Request = req
		return resp, nil
	})

	generated, input, request := runNormalRetryAfterRequest(t, request, 1, "http://normal-budget-retry.test", transport, nil)
	require.False(t, executeRetryAfterRequest(t, request, input, generated),
		"the single retry is spent on the inner retry, so the refusal is the final answer")
	require.Equal(t, 2, hits, "no resend is sent after the inner retry used the budget")
}

func TestHTTPSelfHealRetriesAfterRefusal(t *testing.T) {
	request := normalRetryAfterRequest("self-heal-retry-after", "")
	var mu sync.Mutex
	var schemes []string
	hits := 0
	transport := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		hits++
		hit := hits
		schemes = append(schemes, req.URL.Scheme)
		mu.Unlock()
		switch hit {
		case 1:
			resp := retryAfterResponse(http.StatusBadRequest, "", "The plain HTTP request was sent to HTTPS port")
			resp.Request = req
			return resp, nil
		case 2:
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		default:
			resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
			resp.Request = req
			return resp, nil
		}
	})

	generated, input, request := runNormalRetryAfterRequest(t, request, 2, "http://self-heal-retry.test", transport, nil)
	require.True(t, executeRetryAfterRequest(t, request, input, generated))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 3, hits)
	require.Equal(t, []string{"http", "https", "https"}, schemes,
		"the corrected request is sent again after the Retry-After refusal")
}

type pipeProxyDialer struct {
	dial func() (net.Conn, error)
}

func (p *pipeProxyDialer) Dial(string, string) (net.Conn, error) {
	return p.dial()
}

func pipeTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

func TestUnsafeRawRequestReportsRefusalUnderHTTPSDefaultPort(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = 1
	options.RateLimit = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	governor := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Max: time.Second})
	request := &Request{
		ID:         "unsafe-raw-retry-after",
		Raw:        []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"},
		Unsafe:     true,
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	cert := pipeTLSCertificate(t)
	var mu sync.Mutex
	hits := 0
	proxyDialer := &pipeProxyDialer{dial: func() (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			tlsServer := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tlsServer.Handshake(); err != nil {
				return
			}
			reader := bufio.NewReader(tlsServer)
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(line) == "" {
					break
				}
			}
			mu.Lock()
			hits++
			mu.Unlock()
			response := "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: " + itoa(len(rateLimitPage)) + "\r\n\r\n" + rateLimitPage
			_, _ = tlsServer.Write([]byte(response))
		}()
		return client, nil
	}}
	var dialerInterface proxy.Dialer = proxyDialer
	fastDialerOptions := fastdialer.DefaultOptions
	fastDialerOptions.HostsFile = false
	fastDialerOptions.ResolversFile = false
	fastDialerOptions.DialerTimeout = 2 * time.Second
	fastDialerOptions.ProxyDialer = &dialerInterface
	fastDialer, err := fastdialer.NewDialer(fastDialerOptions)
	require.NoError(t, err)
	t.Cleanup(func() { fastDialer.Close() })

	rawOptions := *rawhttp.DefaultOptions
	rawOptions.FastDialer = fastDialer
	rawOptions.Timeout = 2 * time.Second
	request.rawhttpClient = rawhttp.NewClient(&rawOptions)

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(context.Background(), "https://127.0.0.1")
	generated, err := generator.Make(context.Background(), input, inputData, payloads, map[string]interface{}{})
	require.NoError(t, err)

	require.True(t, executeRetryAfterRequest(t, request, input, generated))
	mu.Lock()
	require.Equal(t, 2, hits)
	mu.Unlock()
	require.Equal(t, 200*time.Millisecond, governor.Delay("127.0.0.1:443"),
		"both refusals are reported under the https default port")
	require.Zero(t, governor.Delay("127.0.0.1:80"))
}

// TestCorrectedRequestSpendsTheSameRetryBudget covers the https correction: the
// corrected request is the same request sent again, so it spends what is left of
// the budget rather than starting another one. With one retry, the refused first
// attempt spends it, and the corrected request has none left to resend.
func TestCorrectedRequestSpendsTheSameRetryBudget(t *testing.T) {
	request := normalRetryAfterRequest("corrected-budget", "")
	var mu sync.Mutex
	hits := 0
	var schemes []string
	transport := retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		hits++
		hit := hits
		schemes = append(schemes, req.URL.Scheme)
		mu.Unlock()
		switch hit {
		case 1:
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		case 2:
			resp := retryAfterResponse(http.StatusBadRequest, "", "The plain HTTP request was sent to HTTPS port")
			resp.Request = req
			return resp, nil
		case 3:
			resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
			resp.Request = req
			return resp, nil
		default:
			resp := retryAfterResponse(http.StatusOK, "", rateLimitPage)
			resp.Request = req
			return resp, nil
		}
	})

	generated, input, request := runNormalRetryAfterRequest(t, request, 1, "http://corrected-budget.test", transport, nil)
	// The corrected request is left holding the 429 it was given, so the matcher
	// does not fire; what this test is about is how many times it was sent.
	executeRetryAfterRequest(t, request, input, generated)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"http", "http", "https"}, schemes)
	require.Equal(t, 3, hits, "the corrected request does not get a second budget to resend with")
}

// TestRefusedBodyIsKeptWhole covers the refusal a resend hands back when it
// cannot wait: the body kept has to be the one the host sent, not the drained
// prefix, or the template reads a shorter answer than arrived and no truncation
// is reported.
func TestRefusedBodyIsKeptWhole(t *testing.T) {
	body := strings.Repeat("x", 20_000)
	resp := &http.Response{
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}

	saved := drainPreservingBody(resp, int64(len(body)))
	require.Len(t, saved.data, len(body))

	restoreRetryAfterBody(resp, saved)
	restored, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, body, string(restored))
	require.Equal(t, int64(len(body)), resp.ContentLength)

	// The limit is what the request would read from a response, not the drain
	// prefix kept for reusing the connection.
	require.Equal(t, int64(20_000), (&Request{MaxSize: 20_000}).retryAfterBodyLimit())
	require.Greater(t, (&Request{}).retryAfterBodyLimit(), drainReqSize)
}

// TestRefusedBodyLimitIsTheSmallerConfiguredSize covers the size the kept answer
// is held to. A configured read size caps the request's own size instead of
// replacing it, so a small read size must not be overridden by a larger MaxSize.
func TestRefusedBodyLimitIsTheSmallerConfiguredSize(t *testing.T) {
	readSize := &protocols.ExecutorOptions{Options: &types.Options{ResponseReadSize: 4_000}}

	require.Equal(t, int64(4_000), (&Request{MaxSize: 20_000, options: readSize}).retryAfterBodyLimit())
	require.Equal(t, int64(4_000), (&Request{options: readSize}).retryAfterBodyLimit())
	require.Equal(t, int64(2_000), (&Request{MaxSize: 2_000, options: readSize}).retryAfterBodyLimit())
}

// TestRefusedBodyKeepsTheAnnouncedLengthWhenCutAtTheLimit covers an answer larger
// than the size the resend keeps. The bytes kept are not the whole answer, so the
// length handed back stays the one the host announced rather than the number of
// bytes kept.
func TestRefusedBodyKeepsTheAnnouncedLengthWhenCutAtTheLimit(t *testing.T) {
	body := strings.Repeat("y", 32_000)
	resp := &http.Response{
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}

	saved := drainPreservingBody(resp, 1_000)
	require.Len(t, saved.data, 1_000)
	require.True(t, saved.truncated)

	restoreRetryAfterBody(resp, saved)
	require.Equal(t, int64(len(body)), resp.ContentLength)

	restored, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, body[:1_000], string(restored))
}

// TestRefusedBodyKeepsAReadErrorAndReportsNoLength covers a read that stops on an
// error partway: the bytes read are kept with the error, the body ends with that
// error, and the length is unknown rather than the bytes kept.
func TestRefusedBodyKeepsAReadErrorAndReportsNoLength(t *testing.T) {
	body := strings.Repeat("z", 5_000)
	readErr := errors.New("connection reset")
	resp := &http.Response{
		Body:          io.NopCloser(io.MultiReader(strings.NewReader(body), iotest.ErrReader(readErr))),
		ContentLength: int64(len(body)),
	}

	saved := drainPreservingBody(resp, int64(len(body))+1)
	require.Len(t, saved.data, len(body))
	require.ErrorIs(t, saved.err, readErr)
	require.False(t, saved.truncated)

	restoreRetryAfterBody(resp, saved)
	require.Equal(t, int64(-1), resp.ContentLength)

	restored, err := io.ReadAll(resp.Body)
	require.ErrorIs(t, err, readErr)
	require.Equal(t, body, string(restored))
}
