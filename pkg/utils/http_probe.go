package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/useragent"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

var commonHttpPorts = []string{
	"80",
	"8080",
}
var defaultHttpSchemes = []string{
	"https",
	"http",
}
var httpFirstSchemes = []string{
	"http",
	"https",
}

// DetermineSchemeOrder returns the schemes to try for a scheme-less input,
// most likely first
func DetermineSchemeOrder(input string) []string {
	authority, _ := splitAuthorityAndSuffix(input)
	if _, port, err := net.SplitHostPort(authority); err == nil {
		// if input has port that is commonly used for HTTP, return http then https
		if sliceutil.Contains(commonHttpPorts, port) {
			return httpFirstSchemes
		}

		// As of 10/2025 shodan shows that ports > 1024 are more likely to expose HTTP
		// hence we test first http then https on higher ports
		// if input has port > 1024, return http then https
		if port, err := strconv.Atoi(port); err == nil && port > 1024 {
			return httpFirstSchemes
		}
	}

	return defaultHttpSchemes
}

// ProbeURL probes the scheme for a URL.
// http schemes are selected with heuristics
// If none succeeds, probing is abandoned for such URLs.
func ProbeURL(input string, httpxclient *httpx.HTTPX) string {
	return ProbeURLWithContext(context.Background(), input, httpxclient)
}

// ProbeURLWithContext is ProbeURL with the probe requests made with ctx.
func ProbeURLWithContext(ctx context.Context, input string, httpxclient *httpx.HTTPX) string {
	normalizedInput := normalizeProbeInput(input)
	schemes := DetermineSchemeOrder(normalizedInput)
	for _, scheme := range schemes {
		formedURL := fmt.Sprintf("%s://%s", scheme, normalizedInput)
		req, err := httpxclient.NewRequestWithContext(ctx, http.MethodHead, formedURL)
		if err != nil {
			continue
		}
		userAgent := useragent.PickRandom()
		req.Header.Set("User-Agent", userAgent.Raw)

		if _, err = httpxclient.Do(req, httpx.UnsafeOptions{}); err != nil {
			continue
		}

		return formedURL
	}
	return ""
}

// ProbeVerifiedURLWithContext is the probe under -verify-tls. It tries https
// only, through client, whose transport verifies the certificate. Falling back
// to plain http would let whoever answers for the host close port 443 and
// receive the scan unencrypted, so an input that does not answer https with a
// certificate that verifies gets no probe result. Redirects are not followed:
// the https response is enough, and a Location may point to plain http.
// A failed request is tried up to retries more times (-retries), except a
// certificate that does not verify, which is final.
func ProbeVerifiedURLWithContext(ctx context.Context, input string, client *http.Client, retries int) string {
	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	formedURL := "https://" + normalizeProbeInput(input)
	for attempt := 0; attempt <= max(retries, 0); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, formedURL, nil)
		if err != nil {
			return ""
		}
		req.Header.Set("User-Agent", useragent.PickRandom().Raw)
		resp, err := noRedirects.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return formedURL
		}
		var unverified *tls.CertificateVerificationError
		if errors.As(err, &unverified) || ctx.Err() != nil {
			return ""
		}
	}
	return ""
}

// normalizeProbeInput rewrites unbracketed IPv6 literals to bracketed host form.
func normalizeProbeInput(input string) string {
	if strings.HasPrefix(input, "[") {
		return escapeBracketedZone(input)
	}
	if hasURLScheme(input) {
		return input
	}
	host, suffix := splitAuthorityAndSuffix(input)
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return input
	}
	return fmt.Sprintf("[%s]%s", escapeZone(addr.String()), suffix)
}

// hasURLScheme reports whether input has :// before any path, query, or
// fragment delimiter.
func hasURLScheme(input string) bool {
	idx := strings.Index(input, "://")
	if idx < 0 {
		return false
	}
	delimiter := strings.IndexAny(input, "/?#")
	return delimiter < 0 || idx < delimiter
}

func escapeZone(host string) string {
	percent := strings.IndexByte(host, '%')
	if percent < 0 || isPercentEscape(host[percent:]) {
		return host
	}
	return host[:percent] + "%25" + escapeZone(host[percent+1:])
}

func escapeBracketedZone(input string) string {
	end := strings.IndexByte(input, ']')
	if end < 0 {
		return input
	}
	percent := strings.IndexByte(input[:end], '%')
	if percent < 0 || isPercentEscape(input[percent:end]) {
		return input
	}
	return input[:percent] + "%25" + input[percent+1:]
}

func isPercentEscape(s string) bool {
	return strings.HasPrefix(s, "%25")
}

func splitAuthorityAndSuffix(input string) (authority, suffix string) {
	if idx := strings.IndexAny(input, "/?#"); idx >= 0 {
		return input[:idx], input[idx:]
	}
	return input, ""
}

type inputLivenessChecker struct {
	client *httpx.HTTPX
}

// ProbeURL probes the scheme for a URL.
func (i *inputLivenessChecker) ProbeURL(input string) (string, error) {
	return ProbeURL(input, i.client), nil
}

func (i *inputLivenessChecker) Close() error {
	if i.client.Dialer != nil {
		i.client.Dialer.Close()
	}
	return nil
}

// GetInputLivenessChecker returns a new input liveness checker using provided httpx client
func GetInputLivenessChecker(client *httpx.HTTPX) types.InputLivenessProbe {
	x := &inputLivenessChecker{client: client}
	return x
}

type verifiedLivenessChecker struct {
	client  *http.Client
	retries int
}

// ProbeURL probes the URL over https with a verified certificate.
func (v *verifiedLivenessChecker) ProbeURL(input string) (string, error) {
	return ProbeVerifiedURLWithContext(context.Background(), input, v.client, v.retries), nil
}

func (v *verifiedLivenessChecker) Close() error {
	return nil
}

// GetVerifiedInputLivenessChecker returns the input liveness checker of
// -verify-tls, which probes with client and retries (see
// ProbeVerifiedURLWithContext).
func GetVerifiedInputLivenessChecker(client *http.Client, retries int) types.InputLivenessProbe {
	return &verifiedLivenessChecker{client: client, retries: retries}
}
