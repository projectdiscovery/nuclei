// package list implements a hybrid hmap/filekv backed input provider
// for nuclei that can either stream or store results using different kv stores.
package list

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/hmap/filekv"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/nuclei/v3/internal/configuration"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	providerTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/uncover"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/expand"
	uncoverlib "github.com/projectdiscovery/uncover"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	readerutil "github.com/projectdiscovery/utils/reader"
	sliceutil "github.com/projectdiscovery/utils/slice"
	urlutil "github.com/projectdiscovery/utils/url"
)

const DefaultMaxDedupeItemsCount = 10000

// ListInputProvider is a hmap/filekv backed nuclei ListInputProvider provider
// it supports list type of input ex: urls,file,stdin,uncover,etc. (i.e just url not complete request/response)
type ListInputProvider struct {
	ipOptions           *ipOptions
	inputCount          int64
	excludedCount       int64
	dupeCount           int64
	skippedCount        int64
	patternSkippedCount int64
	hostMap             *hybrid.HybridMap
	excludedHosts       map[string]struct{}
	hostMapStream       *filekv.FileDB
	hostMapStreamOnce   sync.Once
	profiles            *targetprofile.Registry
	pinned              bool
	// normalizeURLs collapses targets that address the same resource onto one
	// form before they are deduplicated.
	normalizeURLs bool
	// patterns caps how many targets of one structural shape are kept. Nil or
	// disabled keeps every target.
	patterns *normalize.Fingerprinter
	sync.Once
}

// Options is a wrapper around types.Options structure
type Options struct {
	// Options contains options for hmap provider
	Options *types.Options
	// NotFoundCallback is called for each not found target
	// This overrides error handling for not found target
	NotFoundCallback func(template string) bool
}

// New creates a new hmap backed nuclei Input Provider
// and initializes it based on the passed options Model.
func New(opts *Options) (*ListInputProvider, error) {
	options := opts.Options

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, errors.Wrap(err, "could not create temporary input file")
	}

	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: !options.DisableURLNormalization,
		patterns:      normalize.NewFingerprinter(options.MaxURLsPerPattern),
		ipOptions: &ipOptions{
			ScanAllIPs: options.ScanAllIPs,
			IPV4:       len(options.IPVersion) == 0 || sliceutil.Contains(options.IPVersion, "4"),
			IPV6:       len(options.IPVersion) == 0 || sliceutil.Contains(options.IPVersion, "6"),
			Auto:       len(options.IPVersion) == 0,
		},
		excludedHosts: make(map[string]struct{}),
		profiles:      targetprofile.NewRegistry(configuration.TemplatesDirectory(options, config.DefaultConfig)),
	}
	if options.Stream {
		fkvOptions := filekv.DefaultOptions
		fkvOptions.MaxItems = DefaultMaxDedupeItemsCount
		if tmpFileName, err := fileutil.GetTempFileName(); err != nil {
			return nil, errors.Wrap(err, "could not create temporary input file")
		} else {
			fkvOptions.Path = tmpFileName
		}
		fkv, err := filekv.Open(fkvOptions)
		if err != nil {
			return nil, errors.Wrap(err, "could not create temporary unsorted input file")
		}
		input.hostMapStream = fkv
	}
	if initErr := input.initializeInputSources(opts); initErr != nil {
		return nil, initErr
	}
	if input.excludedCount > 0 {
		gologger.Info().Msgf("Number of hosts excluded from input: %d", input.excludedCount)
	}
	if input.dupeCount > 0 {
		gologger.Info().Msgf("Supplied input was automatically deduplicated (%d removed).", input.dupeCount)
	}
	if input.skippedCount > 0 {
		gologger.Info().Msgf("Number of hosts skipped from input due to exclusion: %d", input.skippedCount)
	}
	if input.patternSkippedCount > 0 {
		gologger.Info().Msgf("Supplied input was limited by max urls per pattern (%d removed).", input.patternSkippedCount)
	}
	return input, nil
}

// Count returns the input count
func (i *ListInputProvider) Count() int64 {
	return i.inputCount
}

// Iterate over all inputs in order
func (i *ListInputProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	if i.hostMapStream != nil {
		i.hostMapStreamOnce.Do(func() {
			if err := i.hostMapStream.Process(); err != nil {
				gologger.Warning().Msgf("error in stream mode processing: %s\n", err)
			}
		})
	}
	callbackFunc := func(k, v []byte) error {
		metaInput := contextargs.NewMetaInput()
		// v holds the target as supplied when the key is a collapsed form
		raw := string(k)
		if len(v) > 0 {
			raw = string(v)
		}
		if err := metaInput.Unmarshal(raw); err != nil {
			return err
		}
		// `-eh` removes entries from the hostMap, but stream mode iterates its
		// own file, which cannot drop a single entry once written.
		if i.isExcludedInput(metaInput) {
			return nil
		}
		if !callback(metaInput) {
			return io.EOF
		}
		return nil
	}
	if i.hostMapStream != nil {
		_ = i.hostMapStream.Scan(callbackFunc)
	} else {
		i.hostMap.Scan(callbackFunc)
	}
}

// TargetProfiles returns the per-target template selections read from input.
func (i *ListInputProvider) TargetProfiles() *targetprofile.Registry {
	return i.profiles
}

// selectedIPs returns address pins for a hostname. An empty pin delegates
// DNS and connection fallback to fastdialer, which races IPv4 and IPv6.
// Set and Del share this selection. With -iv omitted and without -sa, one
// unpinned target is returned. -sa returns every selected address.
func (i *ListInputProvider) selectedIPs(executionId, hostname string) []string {
	if i.ipOptions == nil || (!i.ipOptions.ScanAllIPs && (i.ipOptions.Auto || !i.ipOptions.IPV6)) {
		return []string{""}
	}
	dialers := protocolstate.GetDialersWithId(executionId)
	if dialers == nil {
		gologger.Warning().Msgf("cannot resolve %s: dialer %s not found", hostname, executionId)
		return nil
	}
	dnsData, err := dialers.Fastdialer.GetDNSData(hostname)
	if err != nil {
		gologger.Warning().Msgf("DNS resolution failed for %s: %v", hostname, err)
		if i.ipOptions.IPV4 {
			return []string{""}
		}
		return nil
	}
	if len(dnsData.A) == 0 && len(dnsData.AAAA) == 0 {
		gologger.Warning().Msgf("DNS resolution returned no IP addresses for %s", hostname)
		if i.ipOptions.IPV4 {
			return []string{""}
		}
		return nil
	}
	if i.ipOptions.ScanAllIPs {
		var ips []string
		if i.ipOptions.IPV6 {
			ips = append(ips, dnsData.AAAA...)
		}
		if i.ipOptions.IPV4 {
			ips = append(ips, dnsData.A...)
		}
		if len(ips) == 0 {
			gologger.Warning().Msgf("no DNS addresses matching -iv selection for %s", hostname)
		}
		return ips
	}
	var ips []string
	if i.ipOptions.IPV6 && len(dnsData.AAAA) > 0 {
		ips = append(ips, dnsData.AAAA[0])
	}
	// Explicit -iv 4,6 scans the first IPv6 address and one unpinned target.
	if i.ipOptions.IPV4 {
		ips = append(ips, "")
	}
	if len(ips) == 0 {
		gologger.Warning().Msgf("no IPv6 DNS address found for %s", hostname)
	}
	return ips
}

// Set normalizes and stores passed input values
func (i *ListInputProvider) Set(executionId string, value string) {
	i.set(executionId, value, nil)
}

// normalizeTargetValue trims a target and normalizes its URL form unless the
// user asked to keep URLs exactly as given (-dnm / DisableURLNormalization).
func (i *ListInputProvider) normalizeTargetValue(value string) string {
	URL := strings.TrimSpace(value)
	if !i.normalizeURLs {
		return URL
	}
	return normalizeTargetURL(URL)
}

// set stores value bound to selection; a nil selection runs every template.
func (i *ListInputProvider) set(executionId string, value string, selection *targetprofile.Selection) {
	URL := i.normalizeTargetValue(value)
	if URL == "" {
		return
	}
	// parse hostname if url is given
	urlx, err := urlutil.Parse(URL)
	if err != nil || (urlx != nil && urlx.Host == "") {
		gologger.Debug().Label("url").MsgFunc(func() string {
			if err != nil {
				return fmt.Sprintf("failed to parse url %v got %v skipping ip selection", URL, err)
			}
			return fmt.Sprintf("got empty hostname for %v skipping ip selection", URL)
		})
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.setItem(metaInput, selection)
		return
	}

	// Check if input is ip or hostname
	if iputil.IsIP(urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.setItem(metaInput, selection)
		return
	}

	for _, ip := range i.selectedIPs(executionId, urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		metaInput.CustomIP = ip
		i.setItem(metaInput, selection)
	}
}

// SetWithProbe only sets the input if it is live
func (i *ListInputProvider) SetWithProbe(executionId string, value string, probe providerTypes.InputLivenessProbe) error {
	probedValue, err := probe.ProbeURL(value)
	if err != nil {
		return err
	}
	i.Set(executionId, probedValue)
	return nil
}

// SetWithExclusions normalizes and stores passed input values if not excluded
func (i *ListInputProvider) SetWithExclusions(executionId string, value string) error {
	URL := i.normalizeTargetValue(value)
	if URL == "" {
		return nil
	}
	if i.isExcluded(URL) {
		i.skippedCount++
		return nil
	}
	i.Set(executionId, URL)
	return nil
}

// ListInputProvider is a hmap/filekv backed nuclei ListInputProvider provider
func (i *ListInputProvider) InputType() string {
	return "ListInputProvider"
}

// Close closes the input provider
func (i *ListInputProvider) Close() {
	_ = i.hostMap.Close()
	if i.hostMapStream != nil {
		i.hostMapStream.Close()
	}
}

// initializeInputSources initializes the input sources for hmap input
func (i *ListInputProvider) initializeInputSources(opts *Options) error {
	options := opts.Options

	// Handle targets flags
	for _, target := range options.Targets {
		if err := i.addInput(options.ExecutionId, target); err != nil {
			return err
		}
	}

	// Handle stdin
	if options.Stdin {
		var stdin io.Reader = readerutil.TimeoutReader{Reader: os.Stdin, Timeout: time.Duration(options.InputReadTimeout)}
		if len(options.Targets) > 0 || options.TargetsFilePath != "" {
			// stdin is not a terminal, so nuclei reads targets from it as well.
			// When it stays silent, say so instead of hanging without output:
			// CI jobs and subprocesses often inherit a stdin that never closes.
			logger := options.Logger
			if logger == nil {
				logger = gologger.DefaultLogger
			}
			notice := newNoticeReader(stdin, stdinNoticeDelay, func() {
				logger.Info().Msgf("Waiting for targets on stdin (up to %s, -input-read-timeout); pass -no-stdin if no targets are piped", time.Duration(options.InputReadTimeout))
			})
			defer notice.stop()
			stdin = notice
		}
		if err := i.scanInputFromReader(options.ExecutionId, stdin); err != nil {
			return err
		}
	}

	// Handle target file
	if options.TargetsFilePath != "" {
		input, inputErr := os.Open(options.TargetsFilePath)
		if inputErr != nil {
			// Handle cloud based input here.
			if opts.NotFoundCallback == nil || !opts.NotFoundCallback(options.TargetsFilePath) {
				return errors.Wrap(inputErr, "could not open targets file")
			}
		}
		if input != nil {
			err := i.scanInputFromReader(options.ExecutionId, input)
			_ = input.Close()
			if err != nil {
				return err
			}
		}
	}
	if options.Uncover && options.UncoverQuery != nil {
		gologger.Info().Msgf("Running uncover query against: %s", strings.Join(options.UncoverEngine, ","))
		uncoverOpts := &uncoverlib.Options{
			Agents:        options.UncoverEngine,
			Queries:       options.UncoverQuery,
			Limit:         options.UncoverLimit,
			MaxRetry:      options.Retries,
			Timeout:       options.Timeout,
			RateLimit:     uint(options.UncoverRateLimit),
			RateLimitUnit: time.Minute, // default unit is minute
		}
		ch, err := uncover.GetTargetsFromUncover(context.TODO(), options.UncoverField, uncoverOpts)
		if err != nil {
			return err
		}
		for c := range ch {
			i.Set(options.ExecutionId, c)
		}
	}

	if len(options.ExcludeTargets) > 0 {
		i.excludeTargets(options.ExcludeTargets)
	}

	return nil
}

// maxInputLineSize is the longest target line read from a list or stdin.
// bufio.Scanner stops at 64 KiB by default, which a long URL or target line
// can exceed.
const maxInputLineSize = 16 * 1024 * 1024

// scanInputFromReader scans a line of input from reader and passes it for storage
func (i *ListInputProvider) scanInputFromReader(executionId string, reader io.Reader) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxInputLineSize)
	for scanner.Scan() {
		// a UTF-8 byte order mark (written by Windows editors) would
		// otherwise become part of the target and make it unusable
		line := strings.TrimPrefix(scanner.Text(), "\ufeff")
		if err := i.addInput(executionId, line); err != nil {
			return err
		}
	}
	// Scan also stops on a read error or a line over the limit; returning
	// nil then would silently drop the rest of the targets. The stdin read
	// timeout still just ends the input.
	if err := scanner.Err(); err != nil && !errors.Is(err, readerutil.ErrTimeout) {
		return errors.Wrap(err, "could not read input")
	}
	return nil
}

// addInput stores a plain target or a target line, expanding CIDR and ASN
// targets. An invalid target line fails the run: skipping it would drop the
// target, and ignoring its selection would scan it with every template.
func (i *ListInputProvider) addInput(executionId string, item string) error {
	var selection *targetprofile.Selection
	if targetprofile.IsLine(item) {
		line, err := i.profiles.ParseLine(item)
		if err != nil {
			return errors.Wrap(err, "could not parse target line")
		}
		if line.IP != "" {
			i.setPinned(executionId, line)
			return nil
		}
		item, selection = line.Target, line.Selection
	}

	switch {
	case iputil.IsCIDR(item):
		i.addTargets(executionId, expand.CIDR(item), selection)
	case asn.IsASN(item):
		i.addTargets(executionId, expand.ASN(item), selection)
	default:
		i.set(executionId, item, selection)
	}
	return nil
}

// setPinned stores a target pinned to an ip. Its hostname is kept for the Host
// header, SNI and template variables, and connections go to the ip, so the ip
// is checked against the network policy (-eh, -lna) here.
func (i *ListInputProvider) setPinned(executionId string, line targetprofile.Line) {
	// the line is normalized like any other input, so a pinned target and a
	// plain one for the same host end up as the same value
	line.Target = i.normalizeTargetValue(line.Target)
	if dialers := protocolstate.GetDialersWithId(executionId); dialers != nil && dialers.NetworkPolicy != nil {
		if !dialers.NetworkPolicy.Validate(line.IP) {
			gologger.Warning().Msgf("Skipping %s: ip %s is not allowed by the network policy", line.Target, line.IP)
			i.skippedCount++
			return
		}
	}
	metaInput := contextargs.NewMetaInput()
	metaInput.Input = line.Target
	metaInput.CustomIP = line.IP
	i.setItem(metaInput, line.Selection)
	i.pinned = true
}

// PinnedTargets reports whether any target was pinned to an ip.
func (i *ListInputProvider) PinnedTargets() bool {
	return i.pinned
}

// isExcluded checks if a URL is in the exclusion list
func (i *ListInputProvider) isExcluded(URL string) bool {
	metaInput := contextargs.NewMetaInput()
	metaInput.Input = URL
	key, err := metaInput.MarshalString()
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return false
	}

	_, exists := i.excludedHosts[key]
	return exists
}

// isExcludedInput reports whether an input was removed by -eh. Entries are
// recorded under their deduplication key, while stream mode stores the target
// as supplied, so both forms are checked.
func (i *ListInputProvider) isExcludedInput(metaInput *contextargs.MetaInput) bool {
	if len(i.excludedHosts) == 0 {
		return false
	}
	if key, err := metaInput.MarshalString(); err == nil {
		if _, exists := i.excludedHosts[key]; exists {
			return true
		}
	}
	if i.normalizeURLs {
		if key := i.normalizedKey(metaInput); key != "" {
			if _, exists := i.excludedHosts[key]; exists {
				return true
			}
		}
	}
	return false
}

func (i *ListInputProvider) Del(executionId string, value string) {
	URL := i.normalizeTargetValue(value)
	if URL == "" {
		return
	}
	// parse hostname if url is given
	urlx, err := urlutil.Parse(URL)
	if err != nil || (urlx != nil && urlx.Host == "") {
		gologger.Debug().Label("url").MsgFunc(func() string {
			if err != nil {
				return fmt.Sprintf("failed to parse url %v got %v skipping ip selection", URL, err)
			}
			return fmt.Sprintf("got empty hostname for %v skipping ip selection", URL)
		})
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.delItem(metaInput)
		return
	}

	// Check if input is ip or hostname
	if iputil.IsIP(urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.delItem(metaInput)
		return
	}

	for _, ip := range i.selectedIPs(executionId, urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		metaInput.CustomIP = ip
		i.delItem(metaInput)
	}
}

// setItem in the kv store
func (i *ListInputProvider) setItem(metaInput *contextargs.MetaInput, selection *targetprofile.Selection) {
	key, err := metaInput.MarshalString()
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return
	}
	// A crawled list routinely holds the same resource several times over,
	// differing only by host case, a fragment, a default port, a trailing slash
	// or a tracking parameter. Those collapse onto one entry, but the target
	// that is scanned stays exactly as supplied: stripping a parameter from the
	// request would shrink the attack surface, not just the duplicate count.
	// Duplicates are removed before the pattern cap, so a repeated URL does not
	// use up a slot that a later distinct URL still needs.
	dedupKey := key
	if i.normalizeURLs {
		if normalized := i.normalizedKey(metaInput); normalized != "" {
			dedupKey = normalized
		}
	}
	if _, ok := i.hostMap.Get(dedupKey); ok {
		i.dupeCount++
		if i.profiles != nil {
			i.profiles.Merge(metaInput, selection)
		}
		return
	}
	// Past the per-pattern cap the shape is already covered by the targets kept
	// for it, so scanning another of the same shape buys nothing.
	if i.patterns != nil && !i.patterns.AcceptOn(metaInput.Input, metaInput.CustomIP) {
		i.patternSkippedCount++
		return
	}

	if i.profiles != nil {
		i.profiles.Bind(metaInput, selection)
	}
	i.inputCount++ // tracks target count
	// the entry is keyed by the collapsed form and carries the original, which
	// is what Iterate hands back to the engine
	_ = i.hostMap.Set(dedupKey, []byte(key))
	if i.hostMapStream != nil {
		i.setHostMapStream(key)
	}
}

// normalizedKey returns the deduplication key for a target, or "" when the
// value is not a URL and has no collapsed form.
func (i *ListInputProvider) normalizedKey(metaInput *contextargs.MetaInput) string {
	collapsed := normalize.URL(metaInput.Input)
	// Preserve non-empty fragments so distinct SPA hash routes
	// (e.g. https://example.com/#/a and https://example.com/#/b) are not collapsed.
	if idx := strings.IndexByte(metaInput.Input, '#'); idx >= 0 && idx+1 < len(metaInput.Input) {
		collapsed += metaInput.Input[idx:]
	}
	if collapsed == metaInput.Input {
		return ""
	}
	clone := *metaInput
	clone.Input = collapsed
	key, err := clone.MarshalString()
	if err != nil {
		return ""
	}
	return key
}

const removeTargetsChunkSize = 5000

// excludeTarget is one parsed -eh value: a hostname or ip literal, optionally
// scoped to a port, or a regular expression.
type excludeTarget struct {
	host  string
	port  string
	ip    net.IP
	regex *regexp.Regexp
}

// parseExcludeTarget reads one -eh value. An ip literal, bracketed or not, is
// matched as an ip, never as a regex: the brackets of [2001:db8::1] would
// otherwise read as a character class and remove [2001:db8::10] too. A
// literal url excludes by its host. A port in any form scopes the exclusion
// to that port, so excluding example.com:8443 keeps example.com on 443 and
// 8080. Only a value that is none of these and carries regex syntax keeps
// regex semantics, as the dial-time exclusion rules in protocolstate do; a
// plain hostname or ip is not a pattern, so excluding 192.0.2.1 must keep
// 192.0.2.10 and excluding example.com must keep myexample.com.
func parseExcludeTarget(value string) (excludeTarget, bool) {
	if strings.HasPrefix(value, "[") {
		if end := strings.Index(value, "]"); end > 0 {
			if ip := net.ParseIP(value[1:end]); ip != nil {
				switch rest := value[end+1:]; {
				case rest == "":
					return excludeTarget{ip: ip}, true
				case strings.HasPrefix(rest, ":") && !strings.Contains(rest, "/"):
					return excludeTarget{ip: ip, port: rest[1:]}, true
				case strings.Contains(rest, "/"):
					// A bracketed ip literal carrying a path needs URL
					// parsing: the port fast path would swallow the path
					// into the port, and the brackets would read as regex
					// syntax below. Non-IP bracketed values keep their
					// regex semantics.
					if u, err := urlutil.ParseURL(value, true); err == nil && u != nil && u.Hostname() != "" {
						return hostExcludeTarget(u.Hostname(), u.Port()), true
					}
					return excludeTarget{}, false
				}
			}
		}
	}
	if ip := net.ParseIP(value); ip != nil {
		return excludeTarget{ip: ip}, true
	}
	if strings.Contains(value, "://") {
		if u, err := urlutil.ParseURL(value, true); err == nil && u != nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				switch strings.ToLower(u.Scheme) {
				case "http", "ws":
					port = "80"
				case "https", "wss":
					port = "443"
				}
			}
			return hostExcludeTarget(u.Hostname(), port), true
		}
	}
	if strings.ContainsAny(value, `\^$*+?()[]{}|`) {
		if re, err := regexp.Compile(value); err == nil {
			return excludeTarget{regex: re}, true
		}
		return excludeTarget{}, false
	}
	// A value carrying a path (example.com:8443/path) is parsed as a URL:
	// SplitHostPort would swallow the path into the port.
	if !strings.Contains(value, "/") {
		if host, port, err := net.SplitHostPort(value); err == nil {
			return hostExcludeTarget(host, port), true
		}
	}
	targetURL, err := urlutil.ParseURL(value, true)
	if err != nil || targetURL == nil {
		return excludeTarget{}, false
	}
	host := targetURL.Hostname()
	if host == "" {
		host = targetURL.Host
	}
	if host == "" {
		return excludeTarget{}, false
	}
	return hostExcludeTarget(host, targetURL.Port()), true
}

// hostExcludeTarget builds a literal exclude target, treating an ip host as
// an ip so forms like 2001:db8::01 and 2001:db8::1 compare equal.
func hostExcludeTarget(host, port string) excludeTarget {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return excludeTarget{ip: ip, port: port}
	}
	return excludeTarget{host: host, port: port}
}

// matches reports whether a stored target falls under the exclusion. host is
// the target's hostname, port its explicit port, hostWithPort its Host as
// written, which regex entries match against as before.
func (e excludeTarget) matches(host, port, hostWithPort string) bool {
	if e.regex != nil {
		return e.regex.MatchString(hostWithPort)
	}
	if e.port != "" && e.port != port {
		return false
	}
	if e.ip != nil {
		tip := net.ParseIP(host)
		return tip != nil && tip.Equal(e.ip)
	}
	return host == e.host || strings.HasSuffix(host, "."+e.host)
}

// delItem removes all hostMap entries matching any of the given targets in a single scan.
func (i *ListInputProvider) delItem(targets ...*contextargs.MetaInput) {
	var parsed []excludeTarget
	for _, mi := range targets {
		if et, ok := parseExcludeTarget(mi.Input); ok {
			parsed = append(parsed, et)
		}
	}
	if len(parsed) == 0 {
		return
	}

	var keysToDelete []string
	i.hostMap.Scan(func(k, _ []byte) error {
		var tmpMetaInput contextargs.MetaInput
		if err := tmpMetaInput.Unmarshal(string(k)); err != nil {
			return nil
		}
		tmpKey, err := tmpMetaInput.MarshalString()
		if err != nil {
			return nil
		}
		tmpUrl, err := urlutil.ParseURL(tmpMetaInput.Input, true)
		if err != nil {
			return nil
		}
		host := strings.ToLower(strings.TrimSuffix(tmpUrl.Hostname(), "."))
		if host == "" {
			host = strings.ToLower(tmpUrl.Host)
		}
		// A normalized target drops a default port; compare exclusions
		// against the effective port of the stored URL instead.
		port := tmpUrl.Port()
		if port == "" {
			switch strings.ToLower(tmpUrl.Scheme) {
			case "http":
				port = "80"
			case "https":
				port = "443"
			}
		}
		for _, pt := range parsed {
			if pt.matches(host, port, tmpUrl.Host) {
				keysToDelete = append(keysToDelete, tmpKey)
				break
			}
		}
		return nil
	})

	for _, key := range keysToDelete {
		_ = i.hostMap.Del(key)
		i.excludedHosts[key] = struct{}{}
		i.excludedCount++
		i.inputCount--
	}
}

// setHostMapStream sets item in stream mode
func (i *ListInputProvider) setHostMapStream(data string) {
	if _, err := i.hostMapStream.Merge([][]byte{[]byte(data)}); err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return
	}
}

func (i *ListInputProvider) addTargets(executionId string, targets []string, selection *targetprofile.Selection) {
	for _, target := range targets {
		i.set(executionId, target, selection)
	}
}

func (i *ListInputProvider) removeTargets(targets []string) {
	var cidrs []*net.IPNet
	var otherTargets []string

	for _, t := range targets {
		if _, ipnet, err := net.ParseCIDR(t); err == nil {
			cidrs = append(cidrs, ipnet)
		} else {
			otherTargets = append(otherTargets, t)
		}
	}

	// CIDR targets: single scan with containment check
	if len(cidrs) > 0 {
		var keysToDelete []string
		i.hostMap.Scan(func(k, _ []byte) error {
			var mi contextargs.MetaInput
			if err := mi.Unmarshal(string(k)); err != nil {
				return nil
			}
			key, err := mi.MarshalString()
			if err != nil {
				return nil
			}
			parsed, err := urlutil.ParseURL(mi.Input, true)
			if err != nil {
				return nil
			}
			if matchesCIDR(parsed.Hostname(), cidrs) || (mi.CustomIP != "" && matchesCIDR(mi.CustomIP, cidrs)) {
				keysToDelete = append(keysToDelete, key)
			}
			return nil
		})
		for _, key := range keysToDelete {
			_ = i.hostMap.Del(key)
			i.excludedHosts[key] = struct{}{}
			i.excludedCount++
			i.inputCount--
		}
	}

	// other targets: chunked delItem with existing hostname+regex matching
	for start := 0; start < len(otherTargets); start += removeTargetsChunkSize {
		end := start + removeTargetsChunkSize
		if end > len(otherTargets) {
			end = len(otherTargets)
		}
		chunk := otherTargets[start:end]
		metaInputs := make([]*contextargs.MetaInput, 0, len(chunk))
		for _, target := range chunk {
			mi := contextargs.NewMetaInput()
			mi.Input = target
			metaInputs = append(metaInputs, mi)
		}
		i.delItem(metaInputs...)
	}
}

// matchesCIDR reports whether host is an IP contained in any of cidrs.
func matchesCIDR(host string, cidrs []*net.IPNet) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, ipnet := range cidrs {
		if ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

type excludeIndex struct {
	cidrs   []*net.IPNet
	ips     map[string][]string // canonical ip.String() -> ports ("" = any)
	hosts   map[string][]string // normalized host -> ports ("" = any)
	regexes []*regexp.Regexp
}

func newExcludeIndex(targets []string, normalize func(string) string) *excludeIndex {
	idx := &excludeIndex{
		ips:   make(map[string][]string),
		hosts: make(map[string][]string),
	}
	for _, raw := range targets {
		switch {
		case iputil.IsCIDR(raw):
			if _, ipnet, err := net.ParseCIDR(raw); err == nil {
				idx.cidrs = append(idx.cidrs, ipnet)
			}
		case asn.IsASN(raw):
			cidrs, _ := asn.GetCIDRsForASNNum(raw)
			for _, cidr := range cidrs {
				if cidr != nil {
					idx.cidrs = append(idx.cidrs, cidr)
				}
			}
		default:
			val := normalize(raw)
			if val == "" {
				continue
			}
			et, ok := parseExcludeTarget(val)
			if !ok {
				continue
			}
			switch {
			case et.regex != nil:
				idx.regexes = append(idx.regexes, et.regex)
			case et.ip != nil:
				key := et.ip.String()
				idx.ips[key] = append(idx.ips[key], et.port)
			case et.host != "":
				idx.hosts[et.host] = append(idx.hosts[et.host], et.port)
			}
		}
	}
	return idx
}

func (idx *excludeIndex) empty() bool {
	return len(idx.cidrs) == 0 && len(idx.ips) == 0 && len(idx.hosts) == 0 && len(idx.regexes) == 0
}

func portMatches(ports []string, port string) bool {
	for _, p := range ports {
		if p == "" || p == port {
			return true
		}
	}
	return false
}

func (idx *excludeIndex) matches(host, port, hostWithPort, customIP string) bool {
	if len(idx.cidrs) > 0 {
		if matchesCIDR(host, idx.cidrs) || (customIP != "" && matchesCIDR(customIP, idx.cidrs)) {
			return true
		}
	}
	if len(idx.ips) > 0 {
		if tip := net.ParseIP(host); tip != nil {
			if ports, ok := idx.ips[tip.String()]; ok && portMatches(ports, port) {
				return true
			}
		}
	}
	if len(idx.hosts) > 0 && host != "" {
		h := host
		for {
			if ports, ok := idx.hosts[h]; ok && portMatches(ports, port) {
				return true
			}
			dot := strings.IndexByte(h, '.')
			if dot < 0 {
				break
			}
			h = h[dot+1:]
		}
	}
	for _, re := range idx.regexes {
		if re.MatchString(hostWithPort) {
			return true
		}
	}
	return false
}

// excludeTargets indexes all -exclude-targets values once and removes matching
// entries from hostMap in a single scan.
func (i *ListInputProvider) excludeTargets(targets []string) {
	idx := newExcludeIndex(targets, i.normalizeTargetValue)
	if idx.empty() {
		return
	}

	var keysToDelete []string
	i.hostMap.Scan(func(k, _ []byte) error {
		var tmpMetaInput contextargs.MetaInput
		if err := tmpMetaInput.Unmarshal(string(k)); err != nil {
			return nil
		}
		tmpKey, err := tmpMetaInput.MarshalString()
		if err != nil {
			return nil
		}
		tmpUrl, err := urlutil.ParseURL(tmpMetaInput.Input, true)
		if err != nil {
			return nil
		}
		host := strings.ToLower(strings.TrimSuffix(tmpUrl.Hostname(), "."))
		if host == "" {
			host = strings.ToLower(tmpUrl.Host)
		}
		port := tmpUrl.Port()
		if port == "" {
			switch strings.ToLower(tmpUrl.Scheme) {
			case "http":
				port = "80"
			case "https":
				port = "443"
			}
		}
		if idx.matches(host, port, tmpUrl.Host, tmpMetaInput.CustomIP) {
			keysToDelete = append(keysToDelete, tmpKey)
		}
		return nil
	})

	for _, key := range keysToDelete {
		_ = i.hostMap.Del(key)
		i.excludedHosts[key] = struct{}{}
		i.excludedCount++
		i.inputCount--
	}
}
