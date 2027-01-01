package engine

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/launcher/flags"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/chromeshell"
	fileutil "github.com/projectdiscovery/utils/file"
	osutils "github.com/projectdiscovery/utils/os"
)

// Browser is a browser structure for nuclei headless module
type Browser struct {
	customAgent string
	// headerAgent says customAgent was set with -H. That is the scan's decision
	// for every request, so it outranks a template's own user_agent.
	headerAgent    bool
	defaultHeaders map[string]string
	tempDir        string
	engine         *rod.Browser
	options        *types.Options
	launcher       *launcher.Launcher
	proxy          *headlessProxy

	// use getHTTPClient to get the http client
	httpClient     *http.Client
	httpClientOnce *sync.Once

	// use getScreenshotDir to get the screenshot directory
	screenshotDir     string
	screenshotDirErr  error
	screenshotDirOnce sync.Once
}

// startup holds the resources NewWithContext allocates before the Browser
// exists. The Browser owns them once it is built, and Close releases them from
// there, so a failure before that point has to release them itself: the chrome
// process and the profile directory would otherwise outlive the call that
// failed.
type startup struct {
	launcher *launcher.Launcher
	proxy    *headlessProxy
	tempDir  string
}

// cleanup releases what startup allocated. It is safe on a partly filled
// startup and safe to run twice: the proxy closes through its own once guard,
// Kill does nothing for a launcher that never started, and RemoveAll on a
// directory that is already gone does nothing.
func (s *startup) cleanup() {
	if s.proxy != nil {
		_ = s.proxy.Close()
	}
	if s.launcher != nil {
		s.launcher.Kill()
	}
	if s.tempDir != "" {
		_ = os.RemoveAll(s.tempDir)
	}
}

// newHeadlessProxyFunc starts the scan proxy. It is a variable so a test can
// fail the proxy start and check that the profile directory is removed.
var newHeadlessProxyFunc = newHeadlessProxy

// New creates a new nuclei headless browser module
func New(options *types.Options) (*Browser, error) {
	return NewWithContext(context.Background(), options)
}

// NewWithContext creates a new nuclei headless browser module bound to ctx for
// browser preparation.
func NewWithContext(ctx context.Context, options *types.Options) (*Browser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var launcherURL, dataStore string
	var proxyServer *headlessProxy
	var err error
	// started owns what this call allocates before the Browser exists. Every
	// failure below that happens before the Browser is built releases it here.
	started := &startup{}

	var chromeLauncher *launcher.Launcher

	if options.CDPEndpoint == "" {
		dataStore, err = os.MkdirTemp("", "nuclei-*")
		if err != nil {
			return nil, errors.Wrap(err, "could not create temporary directory")
		}
		started.tempDir = dataStore

		browserPath, isChromeShell, err := browserPath(ctx, options)
		if err != nil {
			started.cleanup()
			return nil, err
		}
		proxyServer, err = newHeadlessProxyFunc(options)
		started.proxy = proxyServer
		if err != nil {
			started.cleanup()
			return nil, err
		}

		// newLauncher returns the launcher for path, empty for the default
		// browser.
		newLauncher := func(path string, noSandbox bool) (*launcher.Launcher, error) {
			configured, err := newChromeLauncher(options, dataStore, proxyServer.Addr(), noSandbox)
			if err != nil {
				return nil, err
			}
			if path != "" {
				configured.Bin(path)
			}
			return configured, nil
		}

		noSandbox := MustDisableSandbox()
		launcherURL, err = launchBrowser(browserPath, isChromeShell, func(path string) (string, error) {
			configured, err := newLauncher(path, noSandbox)
			if err != nil {
				return "", err
			}
			chromeLauncher = configured

			url, err := chromeLauncher.Launch()
			if err != nil && !noSandbox && !chromeLauncher.Has(flags.NoSandbox) && isSandboxLaunchError(err) {
				logger := options.Logger
				if logger == nil {
					logger = gologger.DefaultLogger
				}
				logger.Warning().Msgf("Could not start the browser with its sandbox, starting it without sandbox. To keep the sandbox, allow unprivileged user namespaces (for example sysctl kernel.unprivileged_userns_clone=1 or kernel.apparmor_restrict_unprivileged_userns=0) or in docker use a seccomp profile that allows user namespaces (for example --security-opt seccomp=unconfined): %s", sandboxLine(err.Error()))
				chromeLauncher.Kill()
				configured, err = newLauncher(path, true)
				if err != nil {
					return "", err
				}
				chromeLauncher = configured
				url, err = chromeLauncher.Launch()
			}
			return url, err
		})
		started.launcher = chromeLauncher
		if err != nil {
			started.cleanup()
			return nil, err
		}
	} else {
		launcherURL = options.CDPEndpoint
	}

	browser := rod.New().ControlURL(launcherURL)
	if browserErr := browser.Connect(); browserErr != nil {
		// The launcher started a chrome process and the profile directory holds
		// its data, and neither is reachable through a Browser that was never
		// built.
		started.cleanup()
		return nil, browserErr
	}
	defaultHeaders := make(map[string]string)
	customAgent := ""
	for _, option := range options.CustomHeaders {
		parts := strings.SplitN(option, ":", 2)
		if len(parts) != 2 {
			continue
		}
		if strings.EqualFold(parts[0], "User-Agent") {
			customAgent = parts[1]
		} else {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			if k == "" || v == "" {
				continue
			}
			defaultHeaders[k] = v
		}
	}

	engine := &Browser{
		tempDir:        dataStore,
		customAgent:    customAgent,
		headerAgent:    customAgent != "",
		defaultHeaders: defaultHeaders,
		engine:         browser,
		options:        options,
		httpClientOnce: &sync.Once{},
		launcher:       chromeLauncher,
		proxy:          proxyServer,
	}
	return engine, nil
}

// browserPath returns the browser binary to launch, empty for the rod default,
// and whether that binary is chrome-headless-shell.
func browserPath(ctx context.Context, options *types.Options) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	executablePath, err := os.Executable()
	if err != nil {
		return "", false, err
	}

	// if musl is used, most likely we are on alpine linux which is not supported by go-rod, so we fallback to default chrome
	useMusl, _ := fileutil.UseMusl(executablePath)
	if options.UseInstalledChrome || useMusl {
		if chromePath, hasChrome := launcher.LookPath(); hasChrome {
			return chromePath, false, nil
		}
		return "", false, errors.New("the chrome browser is not installed")
	}
	if options.ShowBrowser || !chromeshell.Supported() {
		return "", false, nil
	}

	// Prefer chrome-headless-shell for local headless templates; skip it when
	// headed since the shell binary cannot show a UI.
	downloadCtx, cancel := context.WithTimeout(ctx, chromeshell.DefaultDownloadTimeout)
	defer cancel()
	shellPath, err := chromeshell.EnsureWithOptions(downloadCtx, chromeshell.Options{Proxy: downloadProxy(options)})
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		gologger.Warning().Msgf("Could not prepare chrome-headless-shell, using the default browser: %s\n", err)
		return "", false, nil
	}
	return shellPath, true, nil
}

// downloadProxy returns the scan proxy for the chrome-headless-shell download,
// or empty to use the environment proxy.
func downloadProxy(options *types.Options) string {
	if options.AliveHttpProxy != "" {
		return options.AliveHttpProxy
	}
	return options.AliveSocksProxy
}

// launchBrowser launches browserPath and, only when it is chrome-headless-shell,
// retries once with the default browser. An installed Chrome that fails to
// launch is returned as an error, as before.
func launchBrowser(browserPath string, isChromeShell bool, launch func(string) (string, error)) (string, error) {
	launcherURL, err := launch(browserPath)
	if err == nil || !isChromeShell {
		return launcherURL, err
	}

	gologger.Warning().Msgf("Could not launch chrome-headless-shell, using the default browser: %s\n", err)
	return launch("")
}

// MustDisableSandbox reports whether the browser must run without its sandbox.
// Chrome refuses to start sandboxed as root on Linux, so only that case needs
// "--no-sandbox". Other users keep the sandbox; New falls back to no sandbox
// with a warning when the system can not provide one.
// https://github.com/chromium/chromium/blob/c4d3c31083a2e1481253ff2d24298a1dfe19c754/chrome/test/chromedriver/client/chromedriver.py#L209
func MustDisableSandbox() bool {
	return mustDisableSandbox(osutils.IsLinux(), os.Geteuid())
}

func mustDisableSandbox(linux bool, euid int) bool {
	return linux && euid == 0
}

// lookPath and isWindowsARM64 are variables so tests can stub browser discovery
// and the platform check.
var (
	lookPath       = launcher.LookPath
	isWindowsARM64 = runtime.GOOS == "windows" && runtime.GOARCH == "arm64"
)

// newChromeLauncher returns the launcher for a local browser. User headless
// options are applied last, so "-headless-options no-sandbox" still works.
func newChromeLauncher(options *types.Options, dataStore, proxyAddr string, noSandbox bool) (*launcher.Launcher, error) {
	chromeLauncher := launcher.New().
		Leakless(false).
		Set("disable-crash-reporter").
		Set("disable-gpu").
		Set("disable-notifications").
		Set("hide-scrollbars").
		Set("ignore-certificate-errors").
		Set("ignore-ssl-errors").
		Set("incognito").
		Set("mute-audio").
		Set("window-size", fmt.Sprintf("%d,%d", 1080, 1920)).
		Delete("use-mock-keychain").
		UserDataDir(dataStore).
		// rod adds "--no-sandbox" by default inside containers, so the
		// sandbox is always set explicitly.
		NoSandbox(noSandbox)

	executablePath, err := os.Executable()
	if err != nil {
		return nil, err
	}

	// if musl is used, most likely we are on alpine linux which is not supported by go-rod, so we fallback to default chrome
	useMusl, _ := fileutil.UseMusl(executablePath)
	if options.UseInstalledChrome || useMusl {
		if chromePath, hasChrome := launcher.LookPath(); hasChrome {
			chromeLauncher.Bin(chromePath)
		} else {
			return nil, errors.New("the chrome browser is not installed")
		}
	} else if isWindowsARM64 {
		// go-rod has no chromium download for windows/arm64, so prefer the installed chrome/edge;
		// an explicit rod-bin in -headless-options still overrides it below
		if chromePath, hasChrome := lookPath(); hasChrome {
			chromeLauncher.Bin(chromePath)
		}
	}

	chromeLauncher = chromeLauncher.
		Headless(!options.ShowBrowser).
		Proxy(proxyAddr).
		Set("proxy-bypass-list", "<-loopback>")

	for k, v := range options.ParseHeadlessOptionalArguments() {
		chromeLauncher.Set(flags.Flag(k), v)
	}
	return chromeLauncher, nil
}

// isSandboxLaunchError reports whether the browser exited because its
// sandbox could not be set up, for example "No usable sandbox!".
func isSandboxLaunchError(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "sandbox")
}

// sandboxLine returns the browser output line about the sandbox.
func sandboxLine(value string) string {
	for _, line := range strings.Split(value, "\n") {
		if strings.Contains(strings.ToLower(line), "sandbox") {
			return strings.TrimSpace(line)
		}
	}
	return strings.TrimSpace(value)
}

// SetUserAgent sets custom user agent to the browser
func (b *Browser) SetUserAgent(customUserAgent string) {
	b.customAgent = customUserAgent
}

// UserAgent fetch the currently set custom user agent
func (b *Browser) UserAgent() string {
	return b.customAgent
}

// HasHeaderUserAgent reports whether the scan set a user agent with -H, which
// outranks a template's own user_agent the way it does in the http and websocket
// protocols.
func (b *Browser) HasHeaderUserAgent() bool {
	return b.headerAgent
}

// applyDefaultHeaders setsheaders passed via cli -H flag
func (b *Browser) applyDefaultHeaders(p *rod.Page) error {
	pairs := make([]string, 0, len(b.defaultHeaders)*2+2)

	hasAcceptLanguage := false
	for k := range b.defaultHeaders {
		if strings.EqualFold(k, "Accept-Language") {
			hasAcceptLanguage = true
			break
		}
	}
	if !hasAcceptLanguage {
		pairs = append(pairs, "Accept-Language", "en, en-GB, en-us;")
	}
	for k, v := range b.defaultHeaders {
		pairs = append(pairs, k, v)
	}
	if len(pairs) == 0 {
		return nil
	}
	_, err := p.SetExtraHeaders(pairs)
	return err
}

func (b *Browser) getHTTPClient() (*http.Client, error) {
	var err error
	b.httpClientOnce.Do(func() {
		b.httpClient, err = newHttpClient(b.options)
	})
	return b.httpClient, err
}

// getScreenshotDir returns the directory that holds the screenshots of
// templates when local file access is off. It is created once per browser
// and kept after Close, so the screenshots stay available.
func (b *Browser) getScreenshotDir() (string, error) {
	b.screenshotDirOnce.Do(func() {
		b.screenshotDir, b.screenshotDirErr = os.MkdirTemp("", "nuclei-screenshots-*")
	})
	return b.screenshotDir, b.screenshotDirErr
}

// Close closes the browser engine
//
// When connected over CDP, it does NOT close the browsers.
func (b *Browser) Close() {
	if b.proxy != nil {
		_ = b.proxy.Close()
	}
	if b.options.CDPEndpoint != "" {
		return
	}

	_ = b.engine.Close()
	b.launcher.Kill()
	_ = os.RemoveAll(b.tempDir)
}
