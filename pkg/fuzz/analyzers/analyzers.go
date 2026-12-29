package analyzers

import (
	"context"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Analyzer is an interface for all the analyzers
// that can be used for the fuzzer
type Analyzer interface {
	// Name returns the name of the analyzer
	Name() string
	// ApplyTransformation applies the transformation to the initial payload.
	ApplyInitialTransformation(data string, params map[string]interface{}) string
	// Analyze is the main function for the analyzer
	Analyze(options *Options) (bool, string, error)
}

// AnalyzerTemplate is the template for the analyzer
type AnalyzerTemplate struct {
	// description: |
	//   Name is the name of the analyzer to use
	// values:
	//   - time_delay
	//   - xss_context
	//   - ssti
	//   - sqli_error
	//   - lfi
	//   - open_redirect
	//   - crlf
	//   - ssrf
	//   - cors
	//   - cmdi
	//   - host_header_injection
	Name string `json:"name" yaml:"name"`
	// description: |
	//   Parameters is the parameters for the analyzer
	//
	//   Parameters are different for each analyzer. For example, you can customize
	//   time_delay analyzer with sleep_duration, time_slope_error_range, etc. Refer
	//   to the docs for each analyzer to get an idea about parameters.
	Parameters map[string]interface{} `json:"parameters" yaml:"parameters"`
}

var (
	analyzers map[string]Analyzer
)

// SameHost reports whether two host names name the same host. A host name is
// case insensitive, and a name written as an absolute one carries a trailing
// dot: "example.com." and "EXAMPLE.com" are the same name, so a target that
// points at either one points at the host the probe named.
func SameHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// RegisterAnalyzer registers a new analyzer
func RegisterAnalyzer(name string, analyzer Analyzer) {
	analyzers[name] = analyzer
}

// GetAnalyzer returns the analyzer for a given name
func GetAnalyzer(name string) Analyzer {
	return analyzers[name]
}

func init() {
	analyzers = make(map[string]Analyzer)
}

// IsRateLimitRefusal reports whether err is the scan's rate limiter refusing a
// probe, rather than the probe failing in transit. A refusal ends the analysis:
// the limiter is stopped, so every later probe would be refused too, and a
// result that says "no bug found" would be reporting a scan that never ran.
func IsRateLimitRefusal(err error) bool {
	return errors.Is(err, hostratelimit.ErrLimiterStopped)
}

// Options contains the options for the analyzer
type Options struct {
	FuzzGenerated      fuzz.GeneratedRequest
	HttpClient         *retryablehttp.Client
	ResponseTimeDelay  time.Duration
	AnalyzerParameters map[string]interface{}
	// ProbeTimeout bounds each probe an analyzer sends. The client a scan reuses
	// may carry no clock of its own (a redirect chain is bounded by the request's
	// send deadline instead), and a probe is not that request: without a bound
	// here a probe whose response body is never finished holds the analyzer, and
	// the worker, for good.
	ProbeTimeout time.Duration
	// RateLimitTake, when set, blocks until the scan's global rate limiter
	// permits another request and returns why it refused one. Each analyzer
	// issues several probes per call, so wiring the same limiter the rest of the
	// scan uses keeps DAST analysis within the user's configured rate budget
	// instead of bursting unthrottled traffic at the target. A refusal must stop
	// the probe: sending it anyway is the unthrottled traffic this exists to
	// prevent. It is safe to leave nil (e.g. in unit tests).
	RateLimitTake func() error
}

// RateLimit blocks until the scan's rate limiter allows another request and
// reports a refusal, which the caller must return instead of sending its probe.
// It is a no-op when no limiter was wired (RateLimitTake is nil), so analyzers
// can call it unconditionally before every probe.
func (o *Options) RateLimit() error {
	if o != nil && o.RateLimitTake != nil {
		return o.RateLimitTake()
	}
	return nil
}

// SetValueAndRebuild sets value on the fuzzed component, rebuilds the request,
// and re-applies headers from the original generated request that Rebuild()
// drops. Rebuild() only carries headers present at parse time, so post-parse
// injections (most importantly authentication headers) are lost without this.
// Sharing this keeps every analyzer consistent and authenticated-scan safe.
func SetValueAndRebuild(gr fuzz.GeneratedRequest, value string) (*retryablehttp.Request, error) {
	if err := gr.Component.SetValue(gr.Key, value); err != nil {
		return nil, err
	}
	rebuilt, err := gr.Component.Rebuild()
	if err != nil {
		return nil, err
	}
	if gr.Request != nil {
		if gr.Component.Name() == component.RequestCookieComponent {
			// Done outside the header loop because the live request may no
			// longer carry a Cookie header at all, and the rebuilt request must
			// not resurrect the cookies it had at parse time.
			mergeRequestCookies(rebuilt, gr.Request, gr.Key, value)
		} else if !fuzzingCookieHeader(gr) {
			// Same absence problem for query/path/body/header probes: Rebuild
			// clones the parse-time request, so a Cookie header dropped after
			// parse would otherwise survive. The live request is authoritative,
			// including when it has no cookies. Skip when the header component
			// is itself fuzzing Cookie so the probe payload is not wiped.
			syncLiveCookieHeader(rebuilt, gr.Request)
		}
		for k, vs := range gr.Request.Header {
			// don't clobber the header we are actively fuzzing
			if gr.Component.Name() == component.RequestHeaderComponent && k == gr.Key {
				continue
			}
			if strings.EqualFold(k, "Cookie") {
				continue
			}
			// don't clobber headers the component itself manages on the rebuilt
			// request (e.g. Cookie for the cookie component, Content-Type/Length
			// for the body component); only restore headers that Rebuild dropped
			// (most importantly post-parse auth headers).
			if len(rebuilt.Header.Values(k)) > 0 {
				continue
			}
			rebuilt.Header[k] = vs
		}
	}
	return rebuilt, nil
}

func fuzzingCookieHeader(gr fuzz.GeneratedRequest) bool {
	return gr.Component != nil && gr.Component.Name() == component.RequestHeaderComponent && strings.EqualFold(gr.Key, "Cookie")
}

// syncLiveCookieHeader copies Cookie from the live request onto the rebuilt
// probe, or deletes it when the live request has none. Callers must not use
// this when Cookie is the value under test.
func syncLiveCookieHeader(rebuilt, current *retryablehttp.Request) {
	rebuilt.Header.Del("Cookie")
	if vs := current.Header.Values("Cookie"); len(vs) > 0 {
		rebuilt.Header["Cookie"] = append([]string(nil), vs...)
	}
}

// mergeRequestCookies rebuilds the probe's Cookie header from the live request,
// substituting the fuzzed pair for the cookie under test. The live request is
// authoritative for every other cookie, including its order and any duplicate
// names (Go allows repeated cookie names in a request), so cookies added after
// the component was parsed survive and cookies removed since then are not
// resurrected. Pairs are kept as raw name=value strings: serializing through
// http.Cookie would sanitize quote, semicolon, space and comma bytes that can
// be deliberate fuzzing payloads.
func mergeRequestCookies(rebuilt, current *retryablehttp.Request, fuzzedKey, fuzzedValue string) {
	fuzzed := fuzzedKey + "=" + fuzzedValue

	var merged []string
	var injected bool
	for _, pair := range rawCookiePairs(current.Header.Values("Cookie")) {
		if name, _, _ := strings.Cut(pair, "="); strings.TrimSpace(name) == fuzzedKey {
			// servers disagree on which duplicate wins, so every occurrence of
			// the fuzzed name carries the payload to keep the probe meaningful
			merged = append(merged, fuzzed)
			injected = true
			continue
		}
		merged = append(merged, pair)
	}
	if !injected {
		// the live request dropped the fuzzed cookie; send the payload anyway,
		// otherwise the probe would be indistinguishable from the baseline
		merged = append(merged, fuzzed)
	}

	rebuilt.Header.Del("Cookie")
	if len(merged) > 0 {
		rebuilt.Header.Set("Cookie", strings.Join(merged, "; "))
	}
}

func rawCookiePairs(headers []string) []string {
	var pairs []string
	for _, header := range headers {
		for _, pair := range strings.Split(header, ";") {
			if pair = strings.TrimSpace(pair); pair != "" {
				pairs = append(pairs, pair)
			}
		}
	}
	return pairs
}

// MaxResponseBodyBytes bounds how much of a response body an analyzer reads so a
// hostile or oversized response cannot exhaust memory.
const MaxResponseBodyBytes = 10 * 1024 * 1024 // 10 MiB

// DoAndReadBody sends req and returns the response along with its body, bounded
// by MaxResponseBodyBytes. The body is fully read and closed before returning,
// so callers may still inspect resp.Header afterwards. resp is nil only when the
// request itself failed.
func DoAndReadBody(client *retryablehttp.Client, req *retryablehttp.Request) (*http.Response, string, error) {
	return DoAndReadBodyWithin(client, req, 0)
}

// DoAndReadBodyWithin is DoAndReadBody with a probe deadline. The client an
// analyzer reuses may carry no clock of its own, so a probe whose response body
// never finishes would hold the analyzer, and the worker behind it, for the rest
// of the scan; a timeout bounds it. Zero keeps the probe unbounded.
func DoAndReadBodyWithin(client *retryablehttp.Client, req *retryablehttp.Request, timeout time.Duration) (*http.Response, string, error) {
	if timeout > 0 {
		ctx, cancel := context.WithTimeout(req.Context(), timeout)
		defer cancel()

		req = req.WithContext(ctx)
	}

	resp, err := client.Do(req)
	if err != nil {
		return resp, "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBodyBytes))
	_ = resp.Body.Close()
	if err != nil {
		return resp, "", err
	}
	return resp, string(body), nil
}

// DoWithin sends a probe and gives up at its timeout, headers and body alike.
// The client an analyzer reuses may carry no clock of its own, since a chain that
// runs on its own deadline leaves it without one, and a host that never answers
// would otherwise hold the analyzer, and the worker behind it, for good. The body
// stays readable until the caller closes it. With no timeout the probe is sent as
// it is.
func DoWithin(client *retryablehttp.Client, req *retryablehttp.Request, timeout time.Duration) (*http.Response, error) {
	if timeout <= 0 || req == nil {
		return client.Do(req)
	}

	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		cancel()

		return resp, err
	}
	if resp == nil || resp.Body == nil {
		cancel()

		return resp, nil
	}

	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}

	return resp, nil
}

// cancelOnCloseBody releases a probe's context when the caller closes the body,
// so the body stays readable until then.
type cancelOnCloseBody struct {
	io.ReadCloser

	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()

	return err
}

// SendValueAndReadBody sets value on the fuzzed component, rebuilds the request
// (restoring auth headers Rebuild drops), sends it, and returns the response
// body. This is the shared path for body-signature analyzers (sqli, cmdi, ssti,
// lfi, ssrf), which only inspect the response body.
func SendValueAndReadBody(options *Options, value string) (string, error) {
	rebuilt, err := SetValueAndRebuild(options.FuzzGenerated, value)
	if err != nil {
		return "", err
	}
	if err := options.RateLimit(); err != nil {
		return "", err
	}
	_, body, err := DoAndReadBodyWithin(options.HttpClient, rebuilt, options.ProbeTimeout)
	return body, err
}

var (
	// randMu guards random: analyzers run concurrently across fuzzed components,
	// and math/rand's top-level source is not safe for concurrent use.
	randMu sync.Mutex
	random = rand.New(rand.NewSource(time.Now().UnixNano()))
)

// ApplyPayloadTransformations applies the payload transformations to the payload
// It supports the below payloads -
//   - [RANDNUM] => random number between 1000 and 9999
//   - [RANDSTR] => random string of 4 characters
func ApplyPayloadTransformations(value string) string {
	randomInt := GetRandomInteger()
	randomStr := randStringBytesMask(4)

	value = strings.ReplaceAll(value, "[RANDNUM]", strconv.Itoa(randomInt))
	value = strings.ReplaceAll(value, "[RANDSTR]", randomStr)
	return value
}

const (
	letterBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	// alphaNumLower / alphaLower back the shared RandToken / RandAlphaToken
	// helpers used by analyzers for canary hosts, header names and sentinels.
	alphaNumLower = "abcdefghijklmnopqrstuvwxyz0123456789"
	alphaLower    = "abcdefghijklmnopqrstuvwxyz"
)

// randStringFrom returns a random string of length n drawn from alphabet, using
// the shared mutex-guarded source so it is safe for concurrent analyzers.
func randStringFrom(alphabet string, n int) string {
	b := make([]byte, n)
	randMu.Lock()
	for i := range b {
		b[i] = alphabet[random.Intn(len(alphabet))]
	}
	randMu.Unlock()
	return string(b)
}

func randStringBytesMask(n int) string {
	return randStringFrom(letterBytes, n)
}

// RandToken returns a random lowercase alphanumeric token of length n. It suits
// canary hosts/header names and any sentinel that may legitimately be numeric.
func RandToken(n int) string {
	return randStringFrom(alphaNumLower, n)
}

// RandAlphaToken returns a random lowercase alphabetic token of length n (never
// digits), for sentinels that must not be confused with numeric output (e.g.
// the SSTI arithmetic oracle).
func RandAlphaToken(n int) string {
	return randStringFrom(alphaLower, n)
}

// GetRandomInteger returns a random integer between 1000 and 9999
func GetRandomInteger() int {
	randMu.Lock()
	defer randMu.Unlock()
	return random.Intn(9000) + 1000
}
