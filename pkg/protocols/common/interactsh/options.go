package interactsh

import (
	"fmt"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/client"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/frequency"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Options contains configuration options for interactsh nuclei integration.
type Options struct {
	// ServerURL is the URL of the interactsh server.
	ServerURL string
	// Authorization is the Authorization header value
	Authorization string
	// FeedPath, CorrelationID and Domain select feed mode: interaction URLs
	// are built from a registration another program owns, and its
	// interactions are read from the file at FeedPath (one JSON object per
	// line) instead of polling an interactsh server.
	FeedPath      string
	CorrelationID string
	Domain        string
	// CacheSize is the numbers of requests to keep track of at a time.
	// Older items are discarded in LRU manner in favor of new requests.
	// Zero uses the default; a negative value is refused by New.
	CacheSize int
	// Eviction is the period of time after which to automatically discard
	// interaction requests.
	// Zero uses the default; a negative value is refused by New.
	Eviction time.Duration
	// CooldownPeriod is additional time to wait for interactions after closing
	// of the poller.
	CooldownPeriod time.Duration
	// PollDuration is the time to wait before each poll to the server for interactions.
	// Zero uses the default, except in feed mode, where the duration is required
	// and must be positive before defaults are resolved. A negative value is
	// refused by New either way.
	PollDuration time.Duration
	// Output is the output writer for nuclei
	Output output.Writer
	// IssuesClient is a client for issue exporting
	IssuesClient reporting.Client
	// Progress is the nuclei progress bar implementation.
	Progress progress.Progress
	// Debug specifies whether debugging output should be shown for interactsh-client
	Debug bool
	// DebugRequest outputs interaction request
	DebugRequest bool
	// DebugResponse outputs interaction response
	DebugResponse bool
	// DisableHttpFallback controls http retry in case of https failure for server url
	DisableHttpFallback bool
	// NoInteractsh disables the engine
	NoInteractsh bool
	// NoColor disables printing colors for matches
	NoColor bool
	// Logger is the shared logging instance
	Logger *gologger.Logger

	FuzzParamsFrequency *frequency.Tracker
	StopAtFirstMatch    bool
	HTTPClient          *retryablehttp.Client

	// OnResultNotPersisted is called with the input of a request whose
	// interaction result could not be written to the sink, and the resume entry
	// of the execution that registered it. The interaction arrives from the poll
	// loop after the request that owned it returned, so the execution that has
	// to keep the target is no longer on the stack and is told here instead.
	OnResultNotPersisted func(input string, owner *contextargs.InteractionOwner)
}

// The cache values a caller gets when it leaves the matching Options field at
// its zero value. They are the same values the command line defaults to.
const (
	defaultCacheSize    = 5000
	defaultEviction     = 60 * time.Second
	defaultPollDuration = 5 * time.Second
)

// resolveDefaults fills the cache fields the caller left at zero with the
// defaults and refuses the negative ones, which cannot mean anything: gcache
// panics on a cache size below 1, a negative eviction expires each registration
// the moment it is stored, and a non-positive poll duration panics in
// time.NewTicker ("non-positive interval for NewTicker") when polling starts.
// Zero is the zero value of the struct, so it has to keep meaning "the default"
// for the callers that build Options by hand; feed mode needs a real duration and
// refuses zero itself.
func (options *Options) resolveDefaults() error {
	if options.CacheSize < 0 {
		return fmt.Errorf("-interactions-cache-size cannot be negative, got %d", options.CacheSize)
	}
	if options.Eviction < 0 {
		return fmt.Errorf("-interactions-eviction cannot be negative, got %s", options.Eviction)
	}
	if options.PollDuration < 0 {
		return fmt.Errorf("-interactions-poll-duration cannot be negative, got %s", options.PollDuration)
	}
	if options.CacheSize == 0 {
		options.CacheSize = defaultCacheSize
	}
	if options.Eviction == 0 {
		options.Eviction = defaultEviction
	}
	if options.PollDuration == 0 {
		options.PollDuration = defaultPollDuration
	}
	return nil
}

// DefaultOptions returns the default options for interactsh client
func DefaultOptions(output output.Writer, reporting reporting.Client, progress progress.Progress) *Options {
	return &Options{
		ServerURL:           client.DefaultOptions.ServerURL,
		CacheSize:           defaultCacheSize,
		Eviction:            defaultEviction,
		CooldownPeriod:      5 * time.Second,
		PollDuration:        defaultPollDuration,
		Output:              output,
		IssuesClient:        reporting,
		Progress:            progress,
		DisableHttpFallback: true,
		NoColor:             false,
	}
}
