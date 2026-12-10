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
	proxyList, err := collectProxies(options.Proxy)
	if err != nil {
		return err
	}
	aliveProxy, err := proxyutils.GetAnyAliveProxy(options.Timeout, proxyList...)
	if err != nil {
		return err
	}
	proxyURL, err := url.Parse(aliveProxy)
	if err != nil {
		return errkit.Wrapf(err, "failed to parse proxy got %v", err)
	}
	if options.ProxyInternal {
		setProxyEnv(proxyURL.String())
	}
	switch proxyURL.Scheme {
	case proxyutils.HTTP, proxyutils.HTTPS:
		if options.Logger != nil {
			options.Logger.Verbose().Msgf("Using %s as proxy server", proxyURL.String())
		}
		options.AliveHttpProxy = proxyURL.String()
	case proxyutils.SOCKS5:
		options.AliveSocksProxy = proxyURL.String()
		if options.Logger != nil {
			options.Logger.Verbose().Msgf("Using %s as socket proxy server", proxyURL.String())
		}
	}
	return nil
}

// collectProxies returns the proxies given on the command line and in proxy
// files, in the order they were given.
//
// A value that names an existing file is read as a list, one proxy per line.
// Every entry is trimmed, and blank and comment lines are dropped: a list that
// is indented, or carries a comment header, otherwise reaches url.Parse with
// the padding still on it and fails the whole run. Each proxy is then checked
// against the same rule as the replay proxy, so a malformed entry is named
// here instead of failing later inside the connectivity probe.
func collectProxies(values []string) ([]string, error) {
	var proxies []string
	var files []string
	for _, value := range values {
		if fileutil.FileExists(value) {
			fileProxies, err := readProxyFile(value)
			if err != nil {
				return nil, err
			}
			files = append(files, value)
			proxies = append(proxies, fileProxies...)
			continue
		}
		if value = strings.TrimSpace(value); value != "" {
			proxies = append(proxies, value)
		}
	}
	if len(proxies) == 0 {
		if len(files) > 0 {
			return nil, fmt.Errorf("no proxies found in %s", strings.Join(files, ", "))
		}
		return nil, fmt.Errorf("no proxies found")
	}
	for _, proxy := range proxies {
		if err := validateProxyURL(proxy, "proxy"); err != nil {
			return nil, err
		}
	}
	return proxies, nil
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
		return errkit.Wrapf(err, "invalid %s %q", flag, raw)
	}
	switch proxyURL.Scheme {
	case proxyutils.HTTP, proxyutils.HTTPS, proxyutils.SOCKS5:
		if proxyURL.Host != "" {
			return nil
		}
	}
	return fmt.Errorf("invalid %s %q: want an http, https or socks5 URL", flag, raw)
}
