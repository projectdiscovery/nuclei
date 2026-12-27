package runner

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	proxyutils "github.com/projectdiscovery/utils/proxy"
)

const (
	HTTP_PROXY_ENV  = "HTTP_PROXY"
	HTTPS_PROXY_ENV = "HTTPS_PROXY"
)

var proxyEnvVars = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"http_proxy",
	"https_proxy",
	"ALL_PROXY",
	"all_proxy",
}

func setProxyEnv(proxyURL string) {
	for _, env := range proxyEnvVars {
		_ = os.Setenv(env, proxyURL)
	}
}

// loadProxyServers load list of proxy servers from file or comma separated
func loadProxyServers(options *types.Options) error {
	if len(options.Proxy) == 0 {
		return nil
	}
	proxyList, dropped, err := collectProxies(options.Proxy)
	if err != nil {
		return err
	}
	// an entry that cannot be dialed is dropped with a warning, so one bad
	// line does not stop a run that has a usable proxy
	if options.Logger != nil {
		for _, proxy := range dropped {
			options.Logger.Warning().Msgf("Skipping invalid proxy %s", redactProxy(proxy))
		}
	}
	aliveProxy, err := proxyutils.GetAnyAliveProxy(options.Timeout, proxyList...)
	if err != nil {
		return err
	}
	proxyURL, err := url.Parse(aliveProxy)
	if err != nil {
		// the underlying error repeats the value, which can carry a password
		return fmt.Errorf("failed to parse proxy %s", redactProxy(aliveProxy))
	}
	if options.ProxyInternal {
		setProxyEnv(proxyURL.String())
	}
	switch proxyURL.Scheme {
	case proxyutils.HTTP, proxyutils.HTTPS:
		if options.Logger != nil {
			options.Logger.Verbose().Msgf("Using %s as proxy server", proxyURL.Redacted())
		}
		options.AliveHttpProxy = proxyURL.String()
	case proxyutils.SOCKS5:
		options.AliveSocksProxy = proxyURL.String()
		if options.Logger != nil {
			options.Logger.Verbose().Msgf("Using %s as socket proxy server", proxyURL.Redacted())
		}
	}
	return nil
}

// collectProxies returns the proxies given on the command line and in proxy
// files, in the order they were given, and the values that cannot be dialed.
//
// Every value is trimmed and a blank or comment value is dropped: the flag
// expands a list file before this sees it, so a comment header arrives as a
// plain value, and an indented list otherwise reaches url.Parse with the
// padding still on it. A value that names a file is read as a list.
//
// An entry that fails the check is returned in dropped rather than failing the
// run, as long as one usable entry is left.
func collectProxies(values []string) (proxies []string, dropped []string, err error) {
	var files []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if fileutil.FileExists(value) {
			fileProxies, err := readProxyFile(value)
			if err != nil {
				return nil, nil, err
			}
			files = append(files, value)
			proxies = append(proxies, fileProxies...)
			continue
		}
		proxies = append(proxies, value)
	}
	if len(proxies) == 0 {
		if len(files) > 0 {
			return nil, nil, fmt.Errorf("no proxies found in %s", strings.Join(files, ", "))
		}
		return nil, nil, fmt.Errorf("no proxies found")
	}

	usable := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		if err := validateProxyURL(proxy, "proxy"); err != nil {
			dropped = append(dropped, proxy)
			continue
		}
		usable = append(usable, proxy)
	}
	if len(usable) == 0 {
		redacted := make([]string, 0, len(dropped))
		for _, proxy := range dropped {
			redacted = append(redacted, redactProxy(proxy))
		}
		return nil, dropped, fmt.Errorf("no usable proxy: %s", strings.Join(redacted, ", "))
	}
	return usable, dropped, nil
}

// readProxyFile reads a proxy list file, one proxy per line. The file is
// closed before this returns, so a run with many list files does not hold
// every one of them open.
func readProxyFile(path string) ([]string, error) {
	var proxies []string
	for line, err := range fileutil.Lines(path,
		fileutil.WithTrimSpace(),
		fileutil.WithSkipEmpty(),
		fileutil.WithFilter(func(line string) bool { return !strings.HasPrefix(line, "#") }),
	) {
		if err != nil {
			return nil, fmt.Errorf("could not read proxy file %s: %w", path, err)
		}
		proxies = append(proxies, line)
	}
	return proxies, nil
}

// validateReplayProxy rejects a -replay-proxy value the replay client cannot dial
func validateReplayProxy(raw string) error {
	if raw == "" {
		return nil
	}
	return validateProxyURL(raw, "replay proxy")
}

// validateProxyURL checks one proxy value against the schemes the dialers
// support. -proxy and -replay-proxy feed the same clients, so both are held to
// the same rule and report the same message.
func validateProxyURL(raw string, flag string) error {
	proxyURL, err := url.Parse(raw)
	if err != nil {
		// the parse error repeats the value, which can carry a password
		return errkit.Newf("invalid %s %q", flag, redactProxy(raw))
	}
	switch proxyURL.Scheme {
	case proxyutils.HTTP, proxyutils.HTTPS, proxyutils.SOCKS5:
		if proxyURL.Host != "" {
			return nil
		}
	}
	return fmt.Errorf("invalid %s %q: want an http, https or socks5 URL", flag, redactProxy(raw))
}

// redactProxy returns a proxy value with any password replaced, for messages
// and logs.
func redactProxy(raw string) string {
	proxyURL, err := url.Parse(raw)
	if err != nil {
		return redactUnparsedProxy(raw)
	}
	if proxyURL.User == nil {
		// user:pass@host without a scheme parses with "user" as the scheme and
		// the password in the opaque part
		if proxyURL.Opaque != "" {
			return redactUnparsedProxy(raw)
		}
		return raw
	}
	return proxyURL.Redacted()
}

// redactUnparsedProxy drops whatever sits between the scheme and the last @ of
// a value that does not parse, so a password cannot reach a log line.
func redactUnparsedProxy(raw string) string {
	at := strings.LastIndex(raw, "@")
	if at < 0 {
		return raw
	}
	if schemeEnd := strings.Index(raw, "://"); schemeEnd >= 0 && schemeEnd < at {
		return raw[:schemeEnd+len("://")] + "xxxxx" + raw[at:]
	}
	return "xxxxx" + raw[at:]
}
