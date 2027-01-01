package utils

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/stretchr/testify/require"
)

func TestUnwrapError(t *testing.T) {
	require.Equal(t, nil, UnwrapError(nil))

	errOne := fmt.Errorf("error one")
	require.Equal(t, errOne, UnwrapError(errOne))

	errTwo := fmt.Errorf("error with error: %w", errOne)
	require.Equal(t, errOne, UnwrapError(errTwo))

	errThree := fmt.Errorf("error with error: %w", errTwo)
	require.Equal(t, errOne, UnwrapError(errThree))
}

func TestReaderFromPathOrURLStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.yaml":
			_, _ = w.Write([]byte("id: test"))
		case "/forbidden.yaml":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	reader, err := ReaderFromPathOrURL(server.URL+"/ok.yaml", nil)
	require.NoError(t, err)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.Equal(t, "id: test", string(data))

	for _, path := range []string{"/missing.yaml", "/forbidden.yaml"} {
		reader, err := ReaderFromPathOrURL(server.URL+path, nil)
		require.Error(t, err, path)
		require.Nil(t, reader, path)
		require.ErrorContains(t, err, server.URL+path)
	}
}

type stubValidatingCatalog struct {
	catalog.Catalog
	validate func(string) error
}

func (s stubValidatingCatalog) ValidateRemoteURL(rawURL string) error {
	return s.validate(rawURL)
}

func TestReaderFromPathOrURLValidatesRedirects(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("id: redirected-template"))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/download", http.StatusFound)
	}))
	defer redirectSrv.Close()

	deniedCatalog := stubValidatingCatalog{
		validate: func(rawURL string) error {
			return errors.New("redirect host blocked")
		},
	}
	reader, err := ReaderFromPathOrURL(redirectSrv.URL+"/step.yaml", deniedCatalog)
	require.ErrorContains(t, err, "redirect host blocked")
	require.Nil(t, reader)

	allowedCatalog := stubValidatingCatalog{
		validate: func(rawURL string) error {
			return nil
		},
	}
	reader, err = ReaderFromPathOrURL(redirectSrv.URL+"/step.yaml", allowedCatalog)
	require.NoError(t, err)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.Equal(t, "id: redirected-template", string(data))
}

// TestGetRateLimiterTreatsANonPositiveRateAsUnlimited guards the limiter against
// values that cannot be a rate: the limiter panics on a non-positive window and
// turns a negative count into a huge unsigned limit, so neither reaches it. 0 is
// the documented way to ask for no limit and a negative value means the same.
func TestGetRateLimiterTreatsANonPositiveRateAsUnlimited(t *testing.T) {
	// a negative count is not distinguishable from 0 through the limiter's API
	// (both report math.MaxUint32 as their limit), so the count half of the guard
	// is defensive: the value is refused at the command line, which
	// TestValidateOptionsRateLimit covers
	rates := []struct {
		maxTokens int
		duration  time.Duration
	}{{-1, time.Second}, {10, -time.Second}, {0, time.Second}, {10, 0}}
	for _, rate := range rates {
		require.NotPanics(t, func() {
			limiter := GetRateLimiter(context.Background(), rate.maxTokens, rate.duration)
			defer limiter.Stop()
			// a limiter that granted nothing here would not be unlimited
			for range 100 {
				require.NoError(t, limiter.TakeContext(context.Background()))
			}
		}, "rate %d per %s", rate.maxTokens, rate.duration)
	}
}

func TestUpdateRateLimiter(t *testing.T) {
	t.Run("rejects a rate that is not positive", func(t *testing.T) {
		limiter := GetRateLimiter(context.Background(), 10, time.Second)
		defer limiter.Stop()
		for _, rate := range []struct {
			maxTokens int
			duration  time.Duration
		}{{0, time.Second}, {-1, time.Second}, {5, 0}, {5, -time.Second}} {
			require.Error(t, UpdateRateLimiter(limiter, 10, time.Second, rate.maxTokens, rate.duration))
			require.Equal(t, uint(10), limiter.GetLimit())
		}
		if strconv.IntSize == 64 {
			tooMany := int64(math.MaxUint32) + 1
			require.Error(t, UpdateRateLimiter(limiter, 10, time.Second, int(tooMany), time.Second))
			require.Equal(t, uint(10), limiter.GetLimit())
		}
	})

	t.Run("gives an unlimited limiter its window when its count was negative", func(t *testing.T) {
		const window = 50 * time.Millisecond
		// a negative count is the same unlimited state as 0
		limiter := GetRateLimiter(context.Background(), -1, window)
		defer limiter.Stop()
		require.NoError(t, UpdateRateLimiter(limiter, -1, window, 3, window))

		time.Sleep(window + 10*time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		grants := 0
		for limiter.TakeContext(ctx) == nil {
			grants++
		}
		// 3 per 50ms is at most 21 here; a 1ms window would grant about 900
		require.Positive(t, grants)
		require.LessOrEqual(t, grants, 30)
	})

	t.Run("gives an unlimited limiter its window", func(t *testing.T) {
		const window = 50 * time.Millisecond
		limiter := GetRateLimiter(context.Background(), 0, window)
		defer limiter.Stop()
		require.NoError(t, UpdateRateLimiter(limiter, 0, window, 3, window))

		// The first window stays unlimited.
		time.Sleep(window + 10*time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		grants := 0
		for limiter.TakeContext(ctx) == nil {
			grants++
		}
		// 3 per window is at most 21 here, with slack for a late deadline. A
		// 1ms window would grant about 900.
		require.Positive(t, grants)
		require.LessOrEqual(t, grants, 30)
	})
}
