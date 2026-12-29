package rdapclientpool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openrdap/rdap"
	"github.com/openrdap/rdap/bootstrap"
	"github.com/openrdap/rdap/bootstrap/cache"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestBootstrapRegistryResponseIsBounded(t *testing.T) {
	options := types.DefaultOptions()
	options.ExecutionId = t.Name()
	client := newClient(options)

	require.NotSame(t, client.http, client.bootstrap.HTTP)
	transport, ok := client.bootstrap.HTTP.Transport.(*boundedTransport)
	require.True(t, ok, "the bootstrap HTTP client is not bounded")
	require.Equal(t, client.http.Transport, transport.base)

	baseURL, err := url.Parse("https://bootstrap.test/rdap/")
	require.NoError(t, err)
	client.bootstrap.BaseURL = baseURL
	transport.base = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		require.Equal(t, "https://bootstrap.test/rdap/dns.json", req.URL.String())
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), maxRDAPResponseSize+1))),
			Request:    req,
		}, nil
	})

	_, err = client.servers(context.Background(), rdap.NewAutoRequest("example.com"))
	require.ErrorIs(t, err, ErrResponseTooLarge)
}

// A server that runs out the attempt timeout is a failed attempt: the query
// still tries the remaining servers of the registry, each with the request's
// timeout, instead of reporting the timeout after the first server.
func TestTimedOutBootstrapServerTriesTheRemainingServers(t *testing.T) {
	var firstHits, secondHits atomic.Int32

	serverTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "first.test":
			firstHits.Add(1)
			<-req.Context().Done()
			return nil, req.Context().Err()
		case "second.test":
			secondHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/rdap+json"}},
				Body:       io.NopCloser(strings.NewReader(`{"objectClassName":"domain","ldhName":"example.com"}`)),
				Request:    req,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected RDAP URL %s", req.URL)
		}
	})
	bootstrapTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://bootstrap.test/rdap/dns.json" {
			return nil, fmt.Errorf("unexpected bootstrap URL %s", req.URL)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["com"],["https://first.test/","https://second.test/"]]]}`)),
			Request: req,
		}, nil
	})

	baseURL, err := url.Parse("https://bootstrap.test/rdap/")
	require.NoError(t, err)
	client := &Client{
		http: &http.Client{Timeout: 50 * time.Millisecond, Transport: serverTransport},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 50 * time.Millisecond, Transport: bootstrapTransport},
			BaseURL: baseURL,
		},
	}

	response, err := client.Do(context.Background(), rdap.NewAutoRequest("example.com"))
	require.NoError(t, err)
	require.NotNil(t, response)
	require.EqualValues(t, 1, firstHits.Load())
	require.EqualValues(t, 1, secondHits.Load(), "the remaining registry server was not tried after the first timed out")
}

// A scan deadline is the end of the scan, not a failed server attempt: when the
// first registry server runs into it, the remaining servers are not tried and
// the deadline is reported.
func TestExpiredBootstrapContextStopsRemainingServers(t *testing.T) {
	var firstHits, secondHits atomic.Int32

	serverTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "first.test":
			firstHits.Add(1)
			<-req.Context().Done()
			return nil, req.Context().Err()
		case "second.test":
			secondHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/rdap+json"}},
				Body:       io.NopCloser(strings.NewReader(`{"objectClassName":"domain","ldhName":"example.com"}`)),
				Request:    req,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected RDAP URL %s", req.URL)
		}
	})
	bootstrapTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["com"],["https://first.test/","https://second.test/"]]]}`)),
			Request: req,
		}, nil
	})

	baseURL, err := url.Parse("https://bootstrap.test/rdap/")
	require.NoError(t, err)
	client := &Client{
		http: &http.Client{Timeout: 50 * time.Millisecond, Transport: serverTransport},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 50 * time.Millisecond, Transport: bootstrapTransport},
			BaseURL: baseURL,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = client.Do(ctx, rdap.NewAutoRequest("example.com"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1, firstHits.Load())
	require.EqualValues(t, 0, secondHits.Load(), "the remaining registry server was tried after the scan deadline expired")
}

// A cancelled scan stops the bootstrap loop before the remaining servers are
// tried.
func TestCancelledBootstrapContextStopsRemainingServers(t *testing.T) {
	var firstHits, secondHits atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "first.test":
			firstHits.Add(1)
			cancel()
			<-req.Context().Done()
			return nil, req.Context().Err()
		case "second.test":
			secondHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/rdap+json"}},
				Body:       io.NopCloser(strings.NewReader(`{"objectClassName":"domain","ldhName":"example.com"}`)),
				Request:    req,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected RDAP URL %s", req.URL)
		}
	})
	bootstrapTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["com"],["https://first.test/","https://second.test/"]]]}`)),
			Request: req,
		}, nil
	})

	baseURL, err := url.Parse("https://bootstrap.test/rdap/")
	require.NoError(t, err)
	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second, Transport: serverTransport},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 5 * time.Second, Transport: bootstrapTransport},
			BaseURL: baseURL,
		},
	}

	_, err = client.Do(ctx, rdap.NewAutoRequest("example.com"))
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, 1, firstHits.Load())
	require.EqualValues(t, 0, secondHits.Load(), "the remaining registry server was tried after the scan was cancelled")
}

// A query that names no server is answered on the servers of the IANA registry
// for its query type. The registry is fetched once and then shared by every
// query of the scan, so concurrent queries must neither fetch it twice nor race
// on the bootstrap client that holds it.
func TestBootstrapIsFetchedOnceForConcurrentQueries(t *testing.T) {
	// The server records how many queries it is answering at the same time, so
	// the test can tell a parallel client from a serial one without a wall-clock
	// budget: a budget of 400ms for six 100ms queries failed on a loaded macOS
	// runner at 527ms while the queries were in fact parallel.
	var inFlight, maxInFlight atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		current := inFlight.Add(1)
		for {
			high := maxInFlight.Load()
			if current <= high || maxInFlight.CompareAndSwap(high, current) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(100 * time.Millisecond)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
	}))
	t.Cleanup(server.Close)

	var downloads atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downloads.Add(1)
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["com"],["%s/rdap/"]]]}`,
			server.URL)
	}))
	t.Cleanup(registry.Close)

	baseURL, err := url.Parse(registry.URL + "/")
	require.NoError(t, err)

	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 5 * time.Second},
			BaseURL: baseURL,
		},
	}

	const queries = 6
	var wg sync.WaitGroup
	for range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			response, err := client.Do(context.Background(), rdap.NewAutoRequest("example.com"))
			require.NoError(t, err)
			require.NotNil(t, response)
		}()
	}
	wg.Wait()

	require.EqualValues(t, 1, downloads.Load(), "the registry was fetched more than once")
	require.GreaterOrEqual(t, maxInFlight.Load(), int32(2), "the queries were answered one at a time, so they did not run in parallel")
}

// A cancelled scan stops a query that is waiting for its server.
func TestDoStopsOnCancel(t *testing.T) {
	release := make(chan struct{})
	var answered atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		answered.Store(true)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	serverURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)

	client := &Client{http: &http.Client{Timeout: 10 * time.Second}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		request := rdap.NewAutoRequest("example.com")
		request.Server = serverURL
		_, err := client.Do(ctx, request)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		// The handler is still holding release, so the server has not answered:
		// returning at all means the cancellation ended the wait.
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, answered.Load(), "the query returned only after the server answered")
	case <-time.After(3 * time.Second):
		t.Fatal("the query was still waiting on the server 3s after the scan was cancelled")
	}
}

// An already cancelled scan sends nothing.
func TestDoDoesNotQueryWhenCancelled(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(server.Close)

	serverURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)

	client := &Client{http: &http.Client{Timeout: time.Second}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := rdap.NewAutoRequest("example.com")
	request.Server = serverURL

	_, err = client.Do(ctx, request)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, hits.Load(), "a cancelled scan still queried the server")
}

// A server that answers 404 has answered: the registry's next server is not
// asked, the way openrdap stops on the first server that says the object does
// not exist.
func TestBootstrapStopsOnANotFoundAnswer(t *testing.T) {
	var notFoundHits, secondHits atomic.Int32

	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notFoundHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(notFound.Close)

	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"unregistered.example"}`)
	}))
	t.Cleanup(second.Close)

	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["example"],["%s/rdap/","%s/rdap/"]]]}`,
			notFound.URL, second.URL)
	}))
	t.Cleanup(registry.Close)

	baseURL, err := url.Parse(registry.URL + "/")
	require.NoError(t, err)

	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 5 * time.Second},
			BaseURL: baseURL,
		},
	}

	_, err = client.Do(context.Background(), rdap.NewAutoRequest("unregistered.example"))
	require.True(t, ObjectDoesNotExist(err), "the not-found answer is not reported as one: %v", err)
	require.EqualValues(t, 1, notFoundHits.Load(), "the first server was not asked once")
	require.EqualValues(t, 0, secondHits.Load(), "the next server of the registry was asked after a 404")
}

// A 404 whose body cannot be read is still the answer: the object is not
// registered, and asking the next server of the registry would report a
// different reason for an answer this one already gave.
func TestNotFoundWithAnUnreadableBodyStaysNotFound(t *testing.T) {
	var notFoundHits, secondHits atomic.Int32

	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notFoundHits.Add(1)
		// More than is sent: the client's body read ends in an unexpected EOF.
		w.Header().Set("Content-Length", "512")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"errorCode":404`)
	}))
	t.Cleanup(truncated.Close)

	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"unregistered.example"}`)
	}))
	t.Cleanup(second.Close)

	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["example"],["%s/rdap/","%s/rdap/"]]]}`,
			truncated.URL, second.URL)
	}))
	t.Cleanup(registry.Close)

	baseURL, err := url.Parse(registry.URL + "/")
	require.NoError(t, err)

	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 5 * time.Second},
			BaseURL: baseURL,
		},
	}

	_, err = client.Do(context.Background(), rdap.NewAutoRequest("unregistered.example"))
	require.True(t, ObjectDoesNotExist(err), "a 404 with an unreadable body is not reported as one: %v", err)
	require.EqualValues(t, 1, notFoundHits.Load())
	require.EqualValues(t, 0, secondHits.Load(), "the next server of the registry was asked after a 404")
}

// The same answer on a named server: a 404 whose body cannot be read is final,
// not a failed attempt to retry.
func TestNamedServerNotFoundWithAnUnreadableBodyStaysNotFound(t *testing.T) {
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "512")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"errorCode":404`)
	}))
	t.Cleanup(truncated.Close)

	serverURL, err := url.Parse(truncated.URL + "/")
	require.NoError(t, err)

	client := &Client{http: &http.Client{Timeout: 5 * time.Second}}
	request := rdap.NewAutoRequest("unregistered.example")
	request.Server = serverURL

	_, err = client.Do(context.Background(), request)
	require.True(t, ObjectDoesNotExist(err), "a 404 with an unreadable body is not reported as one: %v", err)
}

// A refresh refused for its size leaves the expired registry answering, and a
// registry with no entry for the query answers with nothing rather than an
// error. The size refusal is the reason the query failed, so it is the one
// reported instead of a definitive no-match.
func TestSizeRefusalIsReportedWhenTheExpiredRegistryCannotAnswer(t *testing.T) {
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[]`)
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxRDAPResponseSize+1))
		_, _ = fmt.Fprint(w, `}`)
	}))
	t.Cleanup(huge.Close)

	baseURL, err := url.Parse(huge.URL + "/")
	require.NoError(t, err)

	// openrdap keys a registry fetched from a non-default base URL by a hash of
	// that URL, so the expired copy has to be saved under the same name.
	hasher := sha256.New()
	hasher.Write([]byte(baseURL.String()))
	registryName := hex.EncodeToString(hasher.Sum(nil))[0:6] + "_dns.json"

	registryCache := cache.NewMemoryCache()
	registryCache.SetTimeout(time.Nanosecond)
	require.NoError(t, registryCache.Save(registryName,
		[]byte(`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[]}`)))
	time.Sleep(2 * time.Millisecond)

	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second},
		bootstrap: &bootstrap.Client{
			HTTP: &http.Client{
				Timeout:   30 * time.Second,
				Transport: &boundedTransport{base: http.DefaultTransport},
			},
			BaseURL: baseURL,
			Cache:   registryCache,
		},
	}

	_, err = client.Do(context.Background(), rdap.NewAutoRequest("unregistered.example"))
	require.ErrorIs(t, err, ErrResponseTooLarge,
		"a registry that could not be read is not reported as a no-match: %v", err)
}

// A 404 whose body is refused for its size is still a 404: the status arrived,
// so the answer is final rather than a server to fall back from.
func TestNotFoundWithAnOversizedBodyStaysNotFound(t *testing.T) {
	var secondHits atomic.Int32

	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxRDAPResponseSize+1))
	}))
	t.Cleanup(huge.Close)

	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"unregistered.example"}`)
	}))
	t.Cleanup(second.Close)

	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"version":"1.0","publication":"2026-12-01T00:00:00Z","services":[[["example"],["%s/rdap/","%s/rdap/"]]]}`,
			huge.URL, second.URL)
	}))
	t.Cleanup(registry.Close)

	baseURL, err := url.Parse(registry.URL + "/")
	require.NoError(t, err)

	client := &Client{
		http: &http.Client{Timeout: 5 * time.Second},
		bootstrap: &bootstrap.Client{
			HTTP:    &http.Client{Timeout: 5 * time.Second},
			BaseURL: baseURL,
		},
	}

	_, err = client.Do(context.Background(), rdap.NewAutoRequest("unregistered.example"))
	require.True(t, ObjectDoesNotExist(err), "a 404 whose body was refused is still a 404: %v", err)
	require.EqualValues(t, 0, secondHits.Load(), "the next server of the registry was asked after a 404")
}
