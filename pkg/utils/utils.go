package utils

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cespare/xxhash"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

func IsBlank(value string) bool {
	return strings.TrimSpace(value) == ""
}

func UnwrapError(err error) error {
	for { // get the last wrapped error
		unwrapped := errors.Unwrap(err)
		if unwrapped == nil {
			break
		}
		err = unwrapped
	}
	return err
}

// IsURL tests a string to determine if it is a well-structured url or not.
func IsURL(input string) bool {
	u, err := url.Parse(input)
	return err == nil && u.Scheme != "" && u.Host != ""
}

// ReaderFromPathOrURL reads and returns the contents of a file or url.
func ReaderFromPathOrURL(templatePath string, catalog catalog.Catalog) (io.ReadCloser, error) {
	if IsURL(templatePath) {
		resp, err := retryablehttp.DefaultClient().Get(templatePath)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("could not fetch %s: unexpected status %s", templatePath, resp.Status)
		}
		return resp.Body, nil
	} else {
		f, err := catalog.OpenFile(templatePath)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
}

// StringSliceContains checks if a string slice contains a string.
func StringSliceContains(slice []string, item string) bool {
	for _, i := range slice {
		if strings.EqualFold(i, item) {
			return true
		}
	}
	return false
}

// MapHash generates a hash for any give map
func MapHash[K cmp.Ordered, V any](m map[K]V) uint64 {
	keys := mapsutil.GetSortedKeys(m)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%v:%v\n", k, m[k])
	}
	return xxhash.Sum64([]byte(sb.String()))
}

// GetRateLimiter returns a rate limiter with the given max tokens and duration
// if maxTokens is 0 or duration is 0, it returns an unlimited rate limiter
func GetRateLimiter(ctx context.Context, maxTokens int, duration time.Duration) *ratelimit.Limiter {
	if maxTokens == 0 || duration == 0 {
		return ratelimit.NewUnlimited(ctx)
	}
	return ratelimit.New(ctx, uint(maxTokens), duration)
}

// UpdateRateLimiter changes a running limiter, built by GetRateLimiter with
// curMaxTokens and curDuration, to maxTokens per duration. Both must be
// positive, so the limiter never becomes unlimited. The new rate applies from
// the limiter's next window, at most one duration later; a limiter that was
// unlimited stays unlimited until then.
func UpdateRateLimiter(limiter *ratelimit.Limiter, curMaxTokens int, curDuration time.Duration, maxTokens int, duration time.Duration) error {
	if maxTokens <= 0 || int64(maxTokens) > math.MaxUint32 {
		return fmt.Errorf("rate limit must be between 1 and %d, got %d", uint32(math.MaxUint32), maxTokens)
	}
	if duration <= 0 {
		return fmt.Errorf("rate limit duration must be positive, got %s", duration)
	}
	// An unlimited limiter needs its window before its limit, or SetLimit
	// sizes the window to 1ms. SetDuration also restarts the current window,
	// so it is skipped when the window stays the same.
	if curMaxTokens == 0 || curDuration == 0 || duration != curDuration {
		limiter.SetDuration(duration)
	}
	limiter.SetLimit(uint(maxTokens))
	return nil
}
