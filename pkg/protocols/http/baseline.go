package http

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/baseline"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/retryablehttp-go"
	httpUtils "github.com/projectdiscovery/utils/http"
	urlutil "github.com/projectdiscovery/utils/url"
)

// ErrNoClient is returned when no http client is available to fetch the baseline.
var ErrNoClient = errors.New("no http client available for baseline request")

// baselineMatched reports whether this template's matchers also fire against the
// host's catch-all baseline: a control request to a path that almost certainly
// does not exist. When they do, the match is not specific to the target (the
// host answers everything the same way) and is very likely a false positive, so
// the caller lowers the reported confidence.
//
// Replaying the compiled operators against the baseline is deliberately binary
// and needs no body normalization: we are not diffing responses, only asking
// "would this template have matched a non-existent path too?".
func (request *Request) baselineMatched(input *contextargs.Context, generatedRequest *generatedRequest) bool {
	target := ""
	if generatedRequest != nil {
		target = generatedRequest.URL()
	}
	return request.baselineMatchedWith(input, request.CompiledOperators, request.Match, request.Extract, target)
}

// BaselineMatched reports whether ops also fire against the host's catch-all
// baseline for input. ClusterExecuter uses it to replay each member's own
// operators with the member's own match and extract functions, instead of
// inheriting the shared request's result or its sandbox.
func (request *Request) BaselineMatched(input *contextargs.Context, ops *operators.Operators, match operators.MatchFunc, extract operators.ExtractFunc) bool {
	return request.baselineMatchedWith(input, ops, match, extract, "")
}

func (request *Request) baselineMatchedWith(input *contextargs.Context, ops *operators.Operators, match operators.MatchFunc, extract operators.ExtractFunc, target string) bool {
	if request.options.BaselineCache == nil || ops == nil {
		return false
	}

	if target == "" && input != nil && input.MetaInput != nil {
		target = input.MetaInput.Input
	}
	parsed, err := urlutil.Parse(target)
	if err != nil || parsed.Host == "" {
		return false
	}
	baseURL := parsed.Scheme + "://" + parsed.Host

	baselineRequest, client, cacheKey, err := request.prepareBaseline(input, baseURL, parsed.Host)
	if err != nil {
		return false
	}
	ctx := context.Background()
	if input != nil {
		ctx = input.Context()
	}
	baselineMap, ok := request.options.BaselineCache.GetOrFetch(cacheKey, func() (baseline.Map, error) {
		return request.fetchBaseline(ctx, client, baselineRequest, baseURL)
	})
	if !ok || baselineMap == nil {
		return false
	}

	result, matched := ops.Execute(maps.Clone(baselineMap), match, extract, false)
	return matched && result != nil && result.Matched
}

// prepareBaseline creates a control request with the same effective custom
// headers, authentication, and per-input cookie jar as a normal request.
func (request *Request) prepareBaseline(input *contextargs.Context, baseURL, host string) (*retryablehttp.Request, *retryablehttp.Client, string, error) {
	target := strings.TrimRight(baseURL, "/") + "/" + randomBaselinePath()
	req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, "", err
	}
	generated := &generatedRequest{original: request, request: req}
	request.setCustomHeaders(generated)
	if !request.SkipSecretFile {
		generated.ApplyAuth(request.options.AuthProvider)
	}

	connConfig := request.connConfiguration
	if input != nil && !request.DisableCookie {
		if jar := input.ActiveCookieJar(); jar != nil {
			connConfig = connConfig.Clone()
			// The control request sends the existing cookies but its own
			// Set-Cookie headers stay out of the scan's jar, so the baseline
			// key does not drift when a host rotates cookies.
			connConfig.Connection.SetIsolatedCookieJar(readOnlyCookieJar{jar: jar})
		}
	}
	// a pinned target gets its own client, like the normal request path, so a
	// keep-alive connection to one ip never serves a baseline pinned to another
	poolKey := host
	if input != nil && input.MetaInput != nil && input.MetaInput.CustomIP != "" {
		poolKey += "@" + input.MetaInput.CustomIP
	}
	client, err := httpclientpool.Get(request.options.Options, connConfig, poolKey)
	if err != nil {
		client, err = httpclientpool.Get(request.options.Options, connConfig, "")
	}
	if err != nil || client == nil {
		return nil, nil, "", ErrNoClient
	}
	return req, client, baselineContextKey(baseURL, req, input), nil
}

// baselineContextKey prevents authenticated baselines from being shared across
// different header, query-auth, host-header, or cookie contexts.
func baselineContextKey(baseURL string, req *retryablehttp.Request, input *contextargs.Context) string {
	hash := sha256.New()
	_, _ = fmt.Fprintf(hash, "host=%q\nquery=%q\n", req.Host, req.RawQuery)
	if input != nil && input.MetaInput != nil {
		_, _ = fmt.Fprintf(hash, "customip=%q\n", input.MetaInput.CustomIP)
	}
	keys := make([]string, 0, len(req.Header))
	for key := range req.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := append([]string(nil), req.Header.Values(key)...)
		sort.Strings(values)
		_, _ = fmt.Fprintf(hash, "header=%q:%q\n", key, values)
	}
	if input != nil && req.Request != nil && req.Request.URL != nil {
		if jar := input.ActiveCookieJar(); jar != nil {
			cookies := jar.Cookies(req.Request.URL)
			values := make([]string, 0, len(cookies))
			for _, cookie := range cookies {
				values = append(values, cookie.String())
			}
			sort.Strings(values)
			for _, cookie := range values {
				_, _ = fmt.Fprintf(hash, "cookie=%q\n", cookie)
			}
		}
	}
	return baseURL + "#" + hex.EncodeToString(hash.Sum(nil))
}

// readOnlyCookieJar reads the scan's current cookies for the control request
// without letting its Set-Cookie headers mutate the shared jar.
type readOnlyCookieJar struct {
	jar http.CookieJar
}

func (j readOnlyCookieJar) SetCookies(*url.URL, []*http.Cookie) {}

func (j readOnlyCookieJar) Cookies(u *url.URL) []*http.Cookie {
	return j.jar.Cookies(u)
}

// fetchBaseline sends the prepared control request and converts the response
// into a DSL map a template's operators can replay against.
func (request *Request) fetchBaseline(ctx context.Context, client *retryablehttp.Client, req *retryablehttp.Request, baseURL string) (baseline.Map, error) {
	// respect user rate limiting and host backoff for the extra control request,
	// keyed on the full URL like the normal requests to the same host
	hostKey := req.String()
	if err := request.rateLimitTake(ctx, hostKey); err != nil {
		return nil, err
	}

	resp, err := client.Do(req.WithContext(ctx))
	request.observeHostBackoff(hostKey, resp, err)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	maxBodyLimit := int64(MaxBodyRead)
	if request.MaxSize > 0 {
		maxBodyLimit = int64(request.MaxSize)
	}
	if request.options.Options.ResponseReadSize != 0 {
		maxBodyLimit = int64(request.options.Options.ResponseReadSize)
	}

	respChain := httpUtils.NewResponseChain(resp, maxBodyLimit)
	defer respChain.Close()
	if err := respChain.Fill(); err != nil {
		return nil, err
	}

	dslMap := request.responseToDSLMap(respChain.Response(), baseURL, req.String(), "", respChain.FullResponseString(), respChain.BodyString(), respChain.HeadersString(), 0, nil)
	return baseline.Map(dslMap), nil
}

// randomBaselinePath returns a high-entropy path that is almost certainly absent
// on the target, so a 200/match against it indicates catch-all behavior.
func randomBaselinePath() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "nuclei-baseline-control-path"
	}
	return hex.EncodeToString(buf)
}
