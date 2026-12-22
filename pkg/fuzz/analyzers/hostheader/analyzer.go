// Package hostheader implements a host-header injection analyzer for the
// fuzzer.
//
// It replays the request with a random canary host placed in the Host header
// and in the common host-override headers (X-Forwarded-Host, etc.) and flags an
// issue when that canary host is reflected back into the response — in the
// Location header or as the host of an absolute URL in the body. This is the
// primitive behind password-reset poisoning and web-cache poisoning. The canary
// host is random, so any reflection is unambiguous and needs no baseline.
package hostheader

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
)

const analyzerName = "host_header_injection"

// Analyzer implements the analyzers.Analyzer interface for host-header injection.
type Analyzer struct{}

var _ analyzers.Analyzer = &Analyzer{}

func init() {
	analyzers.RegisterAnalyzer(analyzerName, &Analyzer{})
}

func (a *Analyzer) Name() string {
	return analyzerName
}

func (a *Analyzer) ApplyInitialTransformation(data string, params map[string]interface{}) string {
	return analyzers.ApplyPayloadTransformations(data)
}

// overrideHeaders are the headers (besides Host itself) commonly trusted by
// applications/proxies to derive the effective host.
var overrideHeaders = []string{
	"X-Forwarded-Host",
	"X-Host",
	"X-Forwarded-Server",
	"X-HTTP-Host-Override",
	"Forwarded",
}

var absoluteURLPattern = regexp.MustCompile(`(?i)(?:https?:)?//[^\s"'<>]+`)

// ReflectsCanary reports whether the canary host appears as the host of the
// Location header or of an absolute URL in the body. It is exported and pure so
// it can be unit-tested without a network.
func ReflectsCanary(body, locationHeader, canaryHost string) bool {
	if canaryHost == "" {
		return false
	}
	if locationHeader != "" {
		if u, err := url.Parse(locationHeader); err == nil && strings.EqualFold(u.Hostname(), canaryHost) {
			return true
		}
	}
	if body == "" {
		return false
	}
	for _, candidate := range absoluteURLPattern.FindAllString(body, -1) {
		if u, err := url.Parse(candidate); err == nil && strings.EqualFold(u.Hostname(), canaryHost) {
			return true
		}
	}
	return false
}

// Analyze replays the request with canary host overrides and reports reflection.
func (a *Analyzer) Analyze(options *analyzers.Options) (bool, string, error) {
	if options == nil || options.FuzzGenerated.Component == nil || options.HttpClient == nil {
		return false, "", nil
	}
	gr := options.FuzzGenerated
	canary := randomCanaryHost()

	defer func() {
		_ = gr.Component.SetValue(gr.Key, gr.OriginalValue)
	}()

	// Probe each override header individually, plus a direct Host override.
	probes := append([]string{"Host"}, overrideHeaders...)
	for _, header := range probes {
		rebuilt, err := analyzers.SetValueAndRebuild(gr, gr.OriginalValue)
		if err != nil {
			return false, "", err
		}
		if header == "Host" {
			rebuilt.Host = canary
		} else {
			rebuilt.Header.Set(header, overrideHeaderValue(header, canary))
		}

		if err := options.RateLimit(); err != nil {
			return false, "", err
		}
		resp, body, err := analyzers.DoAndReadBodyWithin(options.HttpClient, rebuilt, options.ProbeTimeout)
		if resp == nil {
			continue
		}
		if err != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		location := resp.Header.Get("Location")
		if ReflectsCanary(body, location, canary) {
			return true, "host header injection: canary host reflected via " + header + " header", nil
		}
	}
	return false, "", nil
}

func overrideHeaderValue(header, canary string) string {
	if header == "Forwarded" {
		return "host=" + canary
	}
	return canary
}

func randomCanaryHost() string {
	return analyzers.RandToken(12) + ".hostcanary.example"
}
