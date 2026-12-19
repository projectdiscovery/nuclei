package utils

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	// already been accepted for it, and returns the winning snapshot bytes.
	SetRemoteTemplateSnapshot(rawURL string, data []byte) []byte
}

// RemoteValidatingCatalog wraps a catalog.Catalog with a RemoteURLValidator so
// remote URL fetches validate every redirect hop against the active policy and
// retain execution-local snapshots of accepted remote templates.
type RemoteValidatingCatalog struct {
	catalog.Catalog
	Validate  func(rawURL string) error
	snapshots sync.Map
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
	v, ok := c.snapshots.Load(rawURL)
	if !ok {
		return nil, false
	}
	data, ok := v.([]byte)
	return data, ok
}

func (c *RemoteValidatingCatalog) SetRemoteTemplateSnapshot(rawURL string, data []byte) []byte {
	if c == nil {
		return data
	}
	stored, _ := c.snapshots.LoadOrStore(rawURL, append([]byte(nil), data...))
	if existing, ok := stored.([]byte); ok {
		return existing
	}
	return data
}

// WithRemoteURLValidator binds cat to validate, unwrapping any prior
// RemoteValidatingCatalog so stale allowlist callbacks are never preserved.
func WithRemoteURLValidator(cat catalog.Catalog, validate func(string) error) *RemoteValidatingCatalog {
	base := cat
	if existing, ok := cat.(*RemoteValidatingCatalog); ok {
		base = existing.Catalog
	}
	return &RemoteValidatingCatalog{
		Catalog:  base,
		Validate: validate,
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

// NewRemoteHTTPClient returns an HTTP client that validates each redirect target
// when validateRedirect is non-nil.
func NewRemoteHTTPClient(validateRedirect func(string) error) *http.Client {
	baseClient := retryablehttp.DefaultClient()
	if validateRedirect == nil {
		return baseClient
	}
	client := *baseClient
	baseCheckRedirect := baseClient.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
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
	return &client
}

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

// GetRateLimiter returns a rate limiter with the given max tokens and duration
// if maxTokens is 0 or duration is 0, it returns an unlimited rate limiter
func GetRateLimiter(ctx context.Context, maxTokens int, duration time.Duration) *ratelimit.Limiter {
	if maxTokens == 0 || duration == 0 {
		return ratelimit.NewUnlimited(ctx)
	}
	return ratelimit.New(ctx, uint(maxTokens), duration)
}
