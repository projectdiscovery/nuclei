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
	"slices"
	"strings"
	"sync"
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

// RemoteURLValidator validates remote URLs (including redirect targets).
type RemoteURLValidator interface {
	ValidateRemoteURL(rawURL string) error
}

// RemoteTemplateSnapshotStore holds execution-local raw template bytes for
// remote URLs fetched under a RemoteURLValidator so filtering and compilation
// operate on the same response without sharing entries across allowlists.
type RemoteTemplateSnapshotStore interface {
	GetRemoteTemplateSnapshot(rawURL string) ([]byte, bool)
	// SetRemoteTemplateSnapshot records data for rawURL only if no snapshot has
	// already been accepted for it, and returns the winning snapshot bytes
	// without sharing the copy held by the store.
	SetRemoteTemplateSnapshot(rawURL string, data []byte) []byte
}

// RemoteTemplateSnapshots holds accepted remote template responses for one
// validation policy so stores sharing a parser can reuse them without sharing
// entries across different allowlists.
type RemoteTemplateSnapshots struct {
	snapshots sync.Map
}

func (s *RemoteTemplateSnapshots) GetRemoteTemplateSnapshot(rawURL string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	v, ok := s.snapshots.Load(rawURL)
	if !ok {
		return nil, false
	}
	data, ok := v.([]byte)
	if !ok {
		return nil, false
	}
	// Hand out a copy: the store owns its bytes, and a caller that trims or
	// rewrites the slice it got back must not change the template the next
	// reader parses.
	return append([]byte(nil), data...), true
}

func (s *RemoteTemplateSnapshots) SetRemoteTemplateSnapshot(rawURL string, data []byte) []byte {
	if s == nil {
		return data
	}
	stored, loaded := s.snapshots.LoadOrStore(rawURL, append([]byte(nil), data...))
	if loaded {
		if existing, ok := stored.([]byte); ok {
			return append([]byte(nil), existing...)
		}
	}
	return data
}

// RemoteTemplatePolicyKey returns a stable key for an effective domain allowlist.
func RemoteTemplatePolicyKey(domains []string) string {
	normalized := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain != "" {
			normalized = append(normalized, domain)
		}
	}
	slices.Sort(normalized)
	normalized = slices.Compact(normalized)
	return strings.Join(normalized, "\n")
}

// RemoteValidatingCatalog wraps a catalog.Catalog with a RemoteURLValidator so
// remote URL fetches validate every redirect hop against the active policy and
// retain execution-local snapshots of accepted remote templates.
type RemoteValidatingCatalog struct {
	catalog.Catalog
	Validate  func(rawURL string) error
	snapshots *RemoteTemplateSnapshots
}

func (c *RemoteValidatingCatalog) ValidateRemoteURL(rawURL string) error {
	if c == nil || c.Validate == nil {
		return nil
	}
	return c.Validate(rawURL)
}

func (c *RemoteValidatingCatalog) GetRemoteTemplateSnapshot(rawURL string) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	return c.snapshots.GetRemoteTemplateSnapshot(rawURL)
}

func (c *RemoteValidatingCatalog) SetRemoteTemplateSnapshot(rawURL string, data []byte) []byte {
	if c == nil {
		return data
	}
	return c.snapshots.SetRemoteTemplateSnapshot(rawURL, data)
}

// WithRemoteURLValidator binds cat to validate, unwrapping any prior
// RemoteValidatingCatalog so stale allowlist callbacks are never preserved.
func WithRemoteURLValidator(cat catalog.Catalog, validate func(string) error) *RemoteValidatingCatalog {
	return WithRemoteURLValidatorSnapshots(cat, validate, nil)
}

// WithRemoteURLValidatorSnapshots binds cat to validate with shared snapshots
// for the active validation policy. A nil snapshots store creates a fresh one.
func WithRemoteURLValidatorSnapshots(cat catalog.Catalog, validate func(string) error, snapshots *RemoteTemplateSnapshots) *RemoteValidatingCatalog {
	base := cat
	if existing, ok := cat.(*RemoteValidatingCatalog); ok {
		base = existing.Catalog
	}
	if snapshots == nil {
		snapshots = &RemoteTemplateSnapshots{}
	}
	return &RemoteValidatingCatalog{
		Catalog:   base,
		Validate:  validate,
		snapshots: snapshots,
	}
}

// ShouldBypassTemplateCache reports whether a template lookup must bypass
// shared template caches because it is a remote URL bound to a per-execution
// RemoteURLValidator policy.
func ShouldBypassTemplateCache(templatePath string, cat catalog.Catalog) bool {
	if !IsURL(templatePath) {
		return false
	}
	_, ok := cat.(RemoteURLValidator)
	return ok
}

func remoteCheckRedirect(validateRedirect func(string) error, baseCheckRedirect func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if validateRedirect == nil {
		return baseCheckRedirect
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if err := validateRedirect(req.URL.String()); err != nil {
			return err
		}
		if baseCheckRedirect != nil {
			return baseCheckRedirect(req, via)
		}
		return nil
	}
}

// NewRemoteHTTPClient returns an HTTP client that validates each redirect target
// when validateRedirect is non-nil.
func NewRemoteHTTPClient(validateRedirect func(string) error) *http.Client {
	baseClient := retryablehttp.DefaultClient()
	if validateRedirect == nil {
		return baseClient
	}
	client := *baseClient
	client.CheckRedirect = remoteCheckRedirect(validateRedirect, baseClient.CheckRedirect)
	return &client
}

// NewRemoteRetryableHTTPClient returns a retryable HTTP client using the
// default single-host retry and timeout options that validates each redirect
// target when validateRedirect is non-nil.
func NewRemoteRetryableHTTPClient(validateRedirect func(string) error) *retryablehttp.Client {
	options := retryablehttp.DefaultOptionsSingle
	if validateRedirect != nil {
		// Keep-alives stay off, as with the shared client the base used, so a
		// client built per fetch leaves no idle connections behind.
		baseClient := retryablehttp.DefaultClient()
		client := *baseClient
		client.CheckRedirect = remoteCheckRedirect(func(rawURL string) error {
			if err := validateRedirect(rawURL); err != nil {
				return &rejectedRedirectError{err: err}
			}
			return nil
		}, baseClient.CheckRedirect)
		options.HttpClient = &client
		// A redirect the policy rejected fails the same way on every attempt.
		defaultRetry := retryablehttp.DefaultRetryPolicy()
		options.CheckRetry = func(ctx context.Context, resp *http.Response, err error) (bool, error) {
			var rejected *rejectedRedirectError
			if errors.As(err, &rejected) {
				return false, nil
			}
			return defaultRetry(ctx, resp, err)
		}
	}
	return retryablehttp.NewClient(options)
}

// rejectedRedirectError marks a redirect target refused by the remote URL policy.
type rejectedRedirectError struct{ err error }

func (e *rejectedRedirectError) Error() string { return e.err.Error() }
func (e *rejectedRedirectError) Unwrap() error { return e.err }

// ReaderFromPathOrURL reads and returns the contents of a file or url.
func ReaderFromPathOrURL(templatePath string, catalog catalog.Catalog) (io.ReadCloser, error) {
	if IsURL(templatePath) {
		var validateRedirect func(string) error
		if validator, ok := catalog.(RemoteURLValidator); ok {
			if err := validator.ValidateRemoteURL(templatePath); err != nil {
				return nil, err
			}
			validateRedirect = validator.ValidateRemoteURL
		}
		resp, err := NewRemoteHTTPClient(validateRedirect).Get(templatePath)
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

// GetRateLimiter returns a rate limiter with the given max tokens and duration.
// A non-positive count or window is unlimited: 0 is the documented way to say
// so, and a negative value has no other meaning, while passing one through
// would turn a negative count into a huge unsigned limit and a negative window
// into a panic in the limiter's ticker.
func GetRateLimiter(ctx context.Context, maxTokens int, duration time.Duration) *ratelimit.Limiter {
	if maxTokens <= 0 || duration <= 0 {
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
	// so it is skipped when the window stays the same. A non-positive current
	// rate is the same unlimited state as 0, which is what GetRateLimiter
	// returns for one.
	if curMaxTokens <= 0 || curDuration <= 0 || duration != curDuration {
		limiter.SetDuration(duration)
	}
	limiter.SetLimit(uint(maxTokens))
	return nil
}
