package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpcache"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func retryAfterResponse(status int, retryAfter, body string) *http.Response {
	header := make(http.Header)
	if retryAfter != "" {
		header.Set("Retry-After", retryAfter)
	}
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func retryAfterTestRequest(retries int, governor *hostbackoff.Governor) *Request {
	return &Request{
		RetryAfter: true,
		options: &protocols.ExecutorOptions{
			Options:     &types.Options{Retries: retries},
			HostBackoff: governor,
		},
	}
}

func TestSendWithRetryAfterKeepsRefusedResponseWhenDeadlineIsTooShort(t *testing.T) {
	governor := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Max: time.Second})
	request := retryAfterTestRequest(1, governor)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	calls := 0
	response := retryAfterResponse(http.StatusTooManyRequests, "1", "slow down")
	resp, err, observed := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
		calls++
		return response, 0, nil
	})

	require.NoError(t, err)
	require.Same(t, response, resp)
	require.False(t, observed, "the refused response was not observed by sendWithRetryAfter")
	require.Equal(t, 1, calls, "a resend that cannot finish before the deadline is not sent")
	require.Zero(t, governor.Delay("example.test:80"), "the response is left for the caller to observe")
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "slow down", string(body), "the refused body is handed back intact")
}

// TestSendWithRetryAfterBoundsTheWaitByTheRequestTimeout covers the raw path: a
// raw request has no retryablehttp request to carry a send deadline, so its
// context has none either, and without a bound the wait outlasts the timeout
// the scan set for the request.
func TestSendWithRetryAfterBoundsTheWaitByTheRequestTimeout(t *testing.T) {
	request := retryAfterTestRequest(1, nil)
	request.options.Options.Timeout = 1

	calls := 0
	started := time.Now()
	response := retryAfterResponse(http.StatusTooManyRequests, "5", "slow down")
	resp, err, _ := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(int) (*http.Response, int, error) {
		calls++

		return response, 0, nil
	})

	require.NoError(t, err)
	require.Same(t, response, resp)
	require.Equal(t, 1, calls, "a wait longer than the request timeout is not started")
	require.Less(t, time.Since(started), time.Second, "the refusal is handed back instead of waiting it out")
}

// TestSendWithRetryAfterUsesTheEarlierDeadline covers an input context that
// already has a deadline: the wait is bounded by whichever comes first, the
// request timeout or the caller's deadline.
func TestSendWithRetryAfterUsesTheEarlierDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		inputTimeout time.Duration
		timeout      int
	}{
		{name: "the caller's deadline comes first", inputTimeout: 100 * time.Millisecond, timeout: 30},
		{name: "the request timeout comes first", inputTimeout: 30 * time.Second, timeout: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := retryAfterTestRequest(1, nil)
			request.options.Options.Timeout = tc.timeout
			ctx, cancel := context.WithTimeout(context.Background(), tc.inputTimeout)
			defer cancel()

			calls := 0
			started := time.Now()
			response := retryAfterResponse(http.StatusTooManyRequests, "5", "slow down")
			resp, err, _ := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
				calls++

				return response, 0, nil
			})

			require.NoError(t, err)
			require.Same(t, response, resp)
			require.Equal(t, 1, calls, "a wait longer than the earlier deadline is not started")
			require.Less(t, time.Since(started), time.Second, "the refusal is handed back instead of waiting it out")
		})
	}
}

func TestSendWithRetryAfterResendsAZeroSecondAsk(t *testing.T) {
	request := retryAfterTestRequest(1, nil)
	calls := 0
	started := time.Now()
	resp, err, observed := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(int) (*http.Response, int, error) {
		calls++
		if calls == 1 {
			return retryAfterResponse(http.StatusTooManyRequests, "0", "slow down"), 0, nil
		}
		return retryAfterResponse(http.StatusOK, "", rateLimitPage), 0, nil
	})

	require.NoError(t, err)
	require.False(t, observed)
	require.Equal(t, 2, calls, "Retry-After: 0 asks for an immediate resend")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Less(t, time.Since(started), time.Second)
}

func TestSendWithRetryAfterRestoresBodyOnCancelledWait(t *testing.T) {
	request := retryAfterTestRequest(1, nil)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	resp, err, observed := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
		calls++
		cancel()
		return retryAfterResponse(http.StatusTooManyRequests, "2", "slow down"), 0, nil
	})

	require.NoError(t, err)
	require.True(t, observed)
	require.Equal(t, 1, calls)
	require.NotNil(t, resp)
	body, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	require.Equal(t, "slow down", string(body), "the drained prefix is put back for the template")
	require.Equal(t, int64(len("slow down")), resp.ContentLength)
}

// TestSendWithRetryAfterKeepsALargeBodyWhole covers the size the fallback keeps
// through the path a cancelled wait takes: the answer is read as far as the scan
// would read it, and the length handed back is the one the host announced.
func TestSendWithRetryAfterKeepsALargeBodyWhole(t *testing.T) {
	request := retryAfterTestRequest(1, nil)
	body := strings.Repeat("w", 20_000)
	ctx, cancel := context.WithCancel(context.Background())
	resp, err, observed := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
		cancel()
		return retryAfterResponse(http.StatusTooManyRequests, "2", body), 0, nil
	})

	require.NoError(t, err)
	require.True(t, observed)
	restored, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	require.Equal(t, body, string(restored), "the refused answer is kept whole, not to the drain prefix")
	require.Equal(t, int64(len(body)), resp.ContentLength)
}

// TestSendWithRetryAfterKeepsAReadSizeAboveTheDefault covers a configured read
// size larger than the default: the scan reads that much from the response, so
// the kept answer is held to the same size rather than to the default.
func TestSendWithRetryAfterKeepsAReadSizeAboveTheDefault(t *testing.T) {
	previous := MaxBodyRead
	MaxBodyRead = 1_000
	t.Cleanup(func() { MaxBodyRead = previous })

	request := retryAfterTestRequest(1, nil)
	request.options.Options.ResponseReadSize = 5_000
	body := strings.Repeat("r", 5_000)
	ctx, cancel := context.WithCancel(context.Background())
	resp, err, observed := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
		cancel()
		return retryAfterResponse(http.StatusTooManyRequests, "2", body), 0, nil
	})

	require.NoError(t, err)
	require.True(t, observed)
	restored, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	require.Equal(t, body, string(restored), "the configured read size is above the default and is what the scan reads")
	require.Equal(t, int64(len(body)), resp.ContentLength)
}

// TestSendWithRetryAfterKeepsAReadError covers a read that stops on an error
// through the fallback: the bytes read are kept with the error and the length is
// unknown rather than the bytes kept.
func TestSendWithRetryAfterKeepsAReadError(t *testing.T) {
	readErr := errors.New("connection reset")
	body := strings.Repeat("e", 2_000)
	request := retryAfterTestRequest(1, nil)
	ctx, cancel := context.WithCancel(context.Background())
	resp, err, observed := request.sendWithRetryAfter(ctx, "http://example.test/", func(int) (*http.Response, int, error) {
		cancel()
		response := retryAfterResponse(http.StatusTooManyRequests, "2", body)
		response.Body = io.NopCloser(io.MultiReader(strings.NewReader(body), iotest.ErrReader(readErr)))
		return response, 0, nil
	})

	require.NoError(t, err)
	require.True(t, observed)
	require.Equal(t, int64(-1), resp.ContentLength)
	restored, readErrGot := io.ReadAll(resp.Body)
	require.ErrorIs(t, readErrGot, readErr)
	require.Equal(t, body, string(restored))
}

func TestSendWithRetryAfterSharesRetryBudgetWithInnerRetries(t *testing.T) {
	t.Run("inner retries consume the budget", func(t *testing.T) {
		request := retryAfterTestRequest(2, nil)
		var budgets []int
		resp, err, observed := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(budget int) (*http.Response, int, error) {
			budgets = append(budgets, budget)
			if len(budgets) == 1 {
				return retryAfterResponse(http.StatusTooManyRequests, "0", "first"), 0, nil
			}
			return retryAfterResponse(http.StatusTooManyRequests, "0", "second"), 1, nil
		})

		require.NoError(t, err)
		require.False(t, observed)
		require.Equal(t, []int{2, 1}, budgets, "the resend gets only the retries the inner client left")
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
		body, readErr := io.ReadAll(resp.Body)
		require.NoError(t, readErr)
		require.Equal(t, "second", string(body), "no budget remains after the second attempt's inner retries")
	})

	t.Run("inner retries exhaust the budget before a resend", func(t *testing.T) {
		request := retryAfterTestRequest(2, nil)
		calls := 0
		resp, err, observed := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(budget int) (*http.Response, int, error) {
			calls++
			require.Equal(t, 2, budget)
			return retryAfterResponse(http.StatusTooManyRequests, "0", "first"), 2, nil
		})

		require.NoError(t, err)
		require.False(t, observed)
		require.Equal(t, 1, calls)
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	})

	t.Run("negative retries are clamped to zero", func(t *testing.T) {
		request := retryAfterTestRequest(-1, nil)
		calls := 0
		_, err, _ := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(budget int) (*http.Response, int, error) {
			calls++
			require.Zero(t, budget)
			return retryAfterResponse(http.StatusTooManyRequests, "0", "first"), 0, nil
		})

		require.NoError(t, err)
		require.Equal(t, 1, calls)
	})
}

func TestSendWithRetryAfterObservesARefusedResponseOnce(t *testing.T) {
	t.Run("refusal observed before the successful resend", func(t *testing.T) {
		governor := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Max: time.Second})
		request := retryAfterTestRequest(1, governor)
		calls := 0
		resp, err, observed := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(int) (*http.Response, int, error) {
			calls++
			if calls == 1 {
				return retryAfterResponse(http.StatusTooManyRequests, "0", "slow down"), 0, nil
			}
			return retryAfterResponse(http.StatusOK, "", rateLimitPage), 0, nil
		})

		require.NoError(t, err)
		require.False(t, observed, "the successful final response still needs to be observed by the caller")
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, 100*time.Millisecond, governor.Delay("example.test:80"), "the refused attempt was reported once")
	})

	t.Run("final refusal is left for the caller", func(t *testing.T) {
		governor := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Factor: 2, Max: time.Second})
		request := retryAfterTestRequest(1, governor)
		calls := 0
		resp, err, observed := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(int) (*http.Response, int, error) {
			calls++
			return retryAfterResponse(http.StatusTooManyRequests, "0", "slow down"), 0, nil
		})

		require.NoError(t, err)
		require.False(t, observed, "the final refused response was not reported by sendWithRetryAfter")
		require.Equal(t, 2, calls)
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
		require.Equal(t, 100*time.Millisecond, governor.Delay("example.test:80"),
			"only the refused attempt before the resend was reported, not the final one")
	})
}

type retryAfterRoundTripper func(*http.Request) (*http.Response, error)

func (f retryAfterRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSendWithRetryAfterDoesNotObserveACacheHit(t *testing.T) {
	var originHits atomic.Int32
	wrapped := httpcache.NewTransportWrapper()(retryAfterRoundTripper(func(req *http.Request) (*http.Response, error) {
		originHits.Add(1)
		resp := retryAfterResponse(http.StatusTooManyRequests, "0", "slow down")
		resp.Request = req
		resp.Header.Set("Cache-Control", "max-age=60")
		return resp, nil
	}))

	const target = "http://retry-after-cache-hit.test/resource"
	get := func() *http.Response {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		require.NoError(t, err)
		resp, err := wrapped.RoundTrip(req)
		require.NoError(t, err)
		return resp
	}
	first := get()
	_, _ = io.Copy(io.Discard, first.Body)
	_ = first.Body.Close()
	cached := get()
	require.True(t, httpcache.ServedFromCache(cached), "the second response has to be served from the cache")

	governor := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Max: time.Second})
	request := retryAfterTestRequest(1, governor)
	calls := 0
	resp, err, observed := request.sendWithRetryAfter(context.Background(), target, func(int) (*http.Response, int, error) {
		calls++
		if calls == 1 {
			return cached, 0, nil
		}
		return retryAfterResponse(http.StatusOK, "", rateLimitPage), 0, nil
	})

	require.NoError(t, err)
	require.False(t, observed)
	require.Equal(t, 2, calls, "the cached 429 still asks for a resend")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int32(1), originHits.Load())
	require.Zero(t, governor.Delay("retry-after-cache-hit.test:80"), "a cache hit did not reach the origin so it must not slow the host")
}

// TestSendWithRetryAfterUsesTheHTTPTimeout covers a scan whose HTTP timeout is set
// apart from the dial timeout it is derived from: the wait is bounded by the HTTP
// timeout, not by the dial one.
func TestSendWithRetryAfterUsesTheHTTPTimeout(t *testing.T) {
	request := retryAfterTestRequest(1, nil)
	request.options.Options.Timeout = 10
	request.options.Options.GetTimeouts().HttpTimeout = time.Second

	calls := 0
	started := time.Now()
	response := retryAfterResponse(http.StatusTooManyRequests, "5", "slow down")
	resp, err, _ := request.sendWithRetryAfter(context.Background(), "http://example.test/", func(int) (*http.Response, int, error) {
		calls++

		return response, 0, nil
	})

	require.NoError(t, err)
	require.Same(t, response, resp)
	require.Equal(t, 1, calls, "a wait longer than the HTTP timeout is not started")
	require.Less(t, time.Since(started), 3*time.Second, "the refusal is handed back instead of waiting it out")
}
