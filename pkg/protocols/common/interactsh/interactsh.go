package interactsh

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"errors"

	"github.com/projectdiscovery/gcache"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/client"
	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/frequency"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Client is a wrapped client for interactsh server.
type Client struct {
	sync.Once
	sync.RWMutex
	cacheOnce          sync.Once
	requestLifecycleMu sync.RWMutex
	bufferMu           sync.Mutex

	options *Options

	// interactsh issues interaction URLs and delivers their interactions: an
	// interactsh server registration, or a feed (see Options.FeedPath).
	interactsh oastSource
	// initErr is why the client could not be created, kept for every caller of
	// URL: only the caller that runs the initialization would otherwise have it.
	initErr error
	// requests is a stored cache for interactsh-url->request-event data.
	requests gcache.Cache[string, *RequestData]
	// interactions is a stored cache for interactsh-interaction->interactsh-url data
	interactions gcache.Cache[string, []*interactshTypes.Interaction]
	// matchedTemplates is a stored cache to track matched templates
	matchedTemplates gcache.Cache[string, bool]
	// interactshURLs is a stored cache to track multiple interactsh markers
	interactshURLs gcache.Cache[string, string]

	eviction         time.Duration
	pollDuration     time.Duration
	cooldownDuration time.Duration

	hostname string

	// determines if wait the cooldown period in case of generated URL
	generated atomic.Bool
	matched   atomic.Bool
	// lastExpirySweep is when dropExpiredRequests last ran, in Unix nanoseconds.
	lastExpirySweep atomic.Int64

	onInteractionMu sync.RWMutex
	onInteraction   func(i *interactshTypes.Interaction, foundRequest *RequestData)
}

var _ IClient = &Client{}

var interactshSNIAnnotationRegex = regexp.MustCompile(`(?m)^[\t ]*@tls-sni:[\t ]*(?:https?://)?interactsh-url[\t ]*$`)

// RequestScope owns the delayed interaction registrations created by one
// engine execution. A shared Client can serve many concurrent executions, but
// each execution still needs its own callback window and deterministic cleanup.
type RequestScope struct {
	client    *Client
	once      sync.Once
	mu        sync.Mutex
	ids       map[string]struct{}
	closing   bool
	callbacks sync.WaitGroup
}

// NewRequestScope creates an execution-scoped interaction lifecycle. Call
// Close after the execution work pool has drained.
func (c *Client) NewRequestScope() *RequestScope {
	return &RequestScope{client: c, ids: make(map[string]struct{})}
}

func (s *RequestScope) track(id string) bool {
	if s == nil || id == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.ids[id] = struct{}{}
	return true
}

func (s *RequestScope) beginCallback() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.callbacks.Add(1)
	return true
}

func (s *RequestScope) endCallback() {
	if s != nil {
		s.callbacks.Done()
	}
}

// Close waits the same callback cooldown used by a standalone Client and the
// eviction deadline of this execution's pending registrations, then removes
// only this execution's unmatched registrations. The shared poller and
// registrations belonging to other executions remain active.
func (s *RequestScope) Close() {
	if s == nil || s.client == nil {
		return
	}
	s.once.Do(func() {
		s.mu.Lock()
		ids := make([]string, 0, len(s.ids))
		for id := range s.ids {
			ids = append(ids, id)
		}
		s.mu.Unlock()
		if len(ids) > 0 {
			s.client.waitForPending(ids, s.client.cooldownDuration)
		}

		// Serialize registration removal with the poller's request lookup and
		// callback admission. A callback that already found this execution's
		// request is counted before closing begins; a later callback cannot start.
		s.client.requestLifecycleMu.Lock()
		s.mu.Lock()
		s.closing = true
		ids = make([]string, 0, len(s.ids))
		for id := range s.ids {
			ids = append(ids, id)
		}
		s.mu.Unlock()
		if s.client.requests != nil {
			for _, id := range ids {
				s.client.requests.Remove(id)
			}
		}
		s.client.requestLifecycleMu.Unlock()

		// Result writers, progress reporters, and issue clients remain owned by
		// the execution until every callback admitted above has completed.
		s.callbacks.Wait()
	})
}

// New returns a new interactsh server client
func New(options *Options) (*Client, error) {
	// In feed mode, check the feed now. The source is otherwise only created
	// when the first template asks for a URL, and a failure there just leaves
	// every OOB template with unresolved variables.
	if options.FeedPath != "" {
		if err := ValidateFeedOptions(options.CorrelationID, options.Domain, options.FeedPath); err != nil {
			return nil, err
		}
		if err := CheckFeedFile(options.FeedPath); err != nil {
			return nil, err
		}
		if options.PollDuration <= 0 {
			return nil, errors.New("interactsh feed poll duration must be positive")
		}
	}
	// The cache values are resolved before the client is built: a size below 1
	// makes gcache panic, and a non-positive eviction drops every registration
	// the moment it is stored. Feed mode checks its poll duration above, so a
	// zero reaching this point is an unset field, not a refused one.
	if err := options.resolveDefaults(); err != nil {
		return nil, err
	}
	interactClient := &Client{
		eviction:         options.Eviction,
		options:          options,
		pollDuration:     options.PollDuration,
		cooldownDuration: options.CooldownPeriod,
	}
	return interactClient, nil
}

func (c *Client) SetInteractionCallback(cb func(interaction *interactshTypes.Interaction, foundRequest *RequestData)) {
	c.onInteractionMu.Lock()
	defer c.onInteractionMu.Unlock()
	c.onInteraction = cb
}

func (c *Client) notifyInteraction(interaction *interactshTypes.Interaction, request *RequestData, err error) {
	c.onInteractionMu.RLock()
	cb := c.onInteraction
	c.onInteractionMu.RUnlock()
	if cb == nil || err != nil || request == nil {
		return
	}
	cb(interaction, request)
}

func (c *Client) initializeCaches() {
	c.cacheOnce.Do(func() {
		requests := gcache.New[string, *RequestData](c.options.CacheSize).LRU().Build()
		interactions := gcache.New[string, []*interactshTypes.Interaction](defaultMaxInteractionsCount).LRU().Build()
		matchedTemplates := gcache.New[string, bool](defaultMaxInteractionsCount).LRU().Build()
		interactshURLs := gcache.New[string, string](defaultMaxInteractionsCount).LRU().Build()

		c.interactions = interactions
		c.matchedTemplates = matchedTemplates
		c.interactshURLs = interactshURLs
		c.requests = requests
	})
}

func (c *Client) poll() error {
	if c.options.NoInteractsh {
		// do not init if disabled
		return ErrInteractshClientNotInitialized
	}
	c.initializeCaches()
	interactsh, err := c.newSource()
	if err != nil {
		return err
	}

	interactURL := interactsh.URL()
	interactDomain := interactURL[strings.Index(interactURL, ".")+1:]
	if c.options.FeedPath != "" {
		gologger.Info().Msgf("Using Interactsh feed %s for %s", c.options.FeedPath, interactDomain)
	} else {
		gologger.Info().Msgf("Using Interactsh Server: %s", interactDomain)
	}

	c.setHostname(interactDomain)

	err = interactsh.StartPolling(c.pollDuration, c.handleInteraction)

	if err != nil {
		_ = interactsh.Close()
		return errkit.Wrap(err, "could not perform interactsh polling")
	}
	// Store the source only once polling has started. URL calls after the
	// first use the stored source without retrying setup, so a source that is
	// not polling must never be stored: its URLs would never be read.
	c.interactsh = interactsh
	return nil
}

// newSource registers with the interactsh server, or opens the feed in feed mode.
func (c *Client) newSource() (oastSource, error) {
	if c.options.FeedPath == "" {
		interactsh, err := client.New(&client.Options{
			ServerURL:           c.options.ServerURL,
			Token:               c.options.Authorization,
			DisableHTTPFallback: c.options.DisableHttpFallback,
			HTTPClient:          c.options.HTTPClient,
			KeepAliveInterval:   time.Minute,
		})
		if err != nil {
			return nil, errkit.Wrap(err, "could not create client")
		}

		return interactsh, nil
	}

	if err := ValidateFeedOptions(
		c.options.CorrelationID,
		c.options.Domain,
		c.options.FeedPath,
	); err != nil {
		return nil, err
	}

	return newFeedSource(
		c.options.FeedPath,
		c.options.CorrelationID,
		c.options.Domain,
	)
}

// requestShouldStopAtFirstMatch checks if further interactions should be stopped
// note: extra care should be taken while using this function since internalEvent is
// synchronized all the time and if caller functions has already acquired lock its best to explicitly specify that
// we could use `TryLock()` but that may over complicate things and need to differentiate
// situations whether to block or skip
func requestShouldStopAtFirstMatch(request *RequestData) bool {
	request.Event.RLock()
	defer request.Event.RUnlock()

	if stop, ok := request.Event.InternalEvent[stopAtFirstMatchAttribute]; ok {
		if v, ok := stop.(bool); ok {
			return v
		}
	}
	return false
}

// handleInteraction routes one interaction the poller just read.
//
// An interaction with no registration to route it to is buffered for the
// registration that follows. So is one that reaches a registered request and
// does not match it: the request it belongs to may not be complete yet, as in a
// template whose condition spans several requests, and the same URL is
// registered again for each of them. Dropping it there would lose the callback
// that the later registration was waiting for.
func (c *Client) handleInteraction(interaction *interactshTypes.Interaction) {
	c.requestLifecycleMu.RLock()
	request, err := c.requests.Get(interaction.UniqueID)
	callbackAdmitted := request != nil && request.Scope.beginCallback()
	c.requestLifecycleMu.RUnlock()
	c.notifyInteraction(interaction, request, err)
	// for more context in github actions
	if strings.EqualFold(os.Getenv("GITHUB_ACTIONS"), "true") && c.options.Debug {
		gologger.DefaultLogger.Print().Msgf("[Interactsh]: got interaction of %v for request %v and error %v", interaction, request, err)
	}
	if errors.Is(err, gcache.KeyNotFoundError) || request == nil {
		// If we don't have any request for this ID, add it to temporary
		// lru cache, so we can correlate when we get an add request.
		c.bufferInteraction(interaction)
		return
	}
	if !callbackAdmitted {
		return
	}
	defer request.Scope.endCallback()

	if requestShouldStopAtFirstMatch(request) || c.options.StopAtFirstMatch {
		if gotItem, err := c.matchedTemplates.Get(eventHash(request.Event)); gotItem && err == nil {
			return
		}
	}

	if !c.processInteractionForRequest(interaction, request, true) {
		c.bufferInteraction(interaction)
	}
}

// bufferInteraction keeps an interaction that matched no registration yet, so a
// registration that follows can replay it.
func (c *Client) bufferInteraction(interaction *interactshTypes.Interaction) {
	c.bufferMu.Lock()
	defer c.bufferMu.Unlock()
	items, err := c.interactions.Get(interaction.UniqueID)
	if errkit.Is(err, gcache.KeyNotFoundError) || items == nil {
		_ = c.interactions.SetWithExpire(interaction.UniqueID, []*interactshTypes.Interaction{interaction}, defaultInteractionDuration)
		return
	}
	items = append(items, interaction)
	_ = c.interactions.SetWithExpire(interaction.UniqueID, items, defaultInteractionDuration)
}

// processInteractionForRequest processes an interaction for a request
// processInteractionForRequest processes one interaction against a request and
// reports whether it matched. live says the interaction just arrived from the
// poller; a replayed one comes out of the buffer and must not count its failure
// again, or one callback would push a parameter toward the fuzzing threshold
// once per registration that replays it.
func (c *Client) processInteractionForRequest(interaction *interactshTypes.Interaction, data *RequestData, live bool) bool {
	var result *operators.Result
	var matched bool
	var templateID string
	data.Event.Lock()
	data.Event.InternalEvent["interactsh_protocol"] = interaction.Protocol
	if strings.EqualFold(interaction.Protocol, "dns") {
		data.Event.InternalEvent["interactsh_request"] = strings.ToLower(interaction.RawRequest)
	} else {
		data.Event.InternalEvent["interactsh_request"] = interaction.RawRequest
	}
	data.Event.InternalEvent["interactsh_response"] = interaction.RawResponse
	data.Event.InternalEvent["interactsh_ip"] = interaction.RemoteAddress
	if data.Operators != nil {
		result, matched = data.Operators.Execute(data.Event.InternalEvent, data.MatchFunc, data.ExtractFunc, c.options.Debug || c.options.DebugRequest || c.options.DebugResponse)
	} else {
		// this is most likely a bug so error instead of warning
		if data.Event.InternalEvent != nil {
			templateID = fmt.Sprint(data.Event.InternalEvent[templateIdAttribute])
		}
	}
	data.Event.Unlock()
	if data.Operators == nil {
		gologger.Error().Msgf("missing compiled operators for '%v' template", templateID)
	}

	// for more context in github actions
	if strings.EqualFold(os.Getenv("GITHUB_ACTIONS"), "true") && c.options.Debug {
		gologger.DefaultLogger.Print().Msgf("[Interactsh]: got result %v and status %v after processing interaction", result, matched)
	}

	fuzzParamsFrequency := data.FuzzParamsFrequency
	if fuzzParamsFrequency == nil {
		fuzzParamsFrequency = c.options.FuzzParamsFrequency
	}
	// Parameter frequency applies only to fuzz-generated requests. Regular OOB
	// requests do not carry the concrete HTTP request/parameter needed to build
	// a frequency key, even though the execution itself owns a tracker.
	if fuzzParamsFrequency != nil && data.Request != nil && data.Operators != nil {
		if !matched {
			if live {
				fuzzParamsFrequency.MarkParameter(data.Parameter, data.Request.String(), data.Operators.TemplateID)
			}
		} else {
			fuzzParamsFrequency.UnmarkParameter(data.Parameter, data.Request.String(), data.Operators.TemplateID)
		}
	}

	// if we don't match, return
	if !matched || result == nil {
		return false
	}
	c.requests.Remove(interaction.UniqueID)

	if data.Event.OperatorsResult != nil {
		data.Event.OperatorsResult.Merge(result)
	} else {
		data.Event.SetOperatorResult(result)
	}
	// ensure payload values are preserved for interactsh-only matches
	data.Event.Lock()
	if data.Event.OperatorsResult != nil && len(data.Event.OperatorsResult.PayloadValues) == 0 {
		if payloads, ok := data.Event.InternalEvent["payloads"].(map[string]interface{}); ok {
			data.Event.OperatorsResult.PayloadValues = payloads
		}
	}
	data.Event.Unlock()

	data.Event.Lock()
	data.Event.Results = data.MakeResultFunc(data.Event)
	for _, event := range data.Event.Results {
		event.Interaction = interaction
	}
	data.Event.Unlock()

	if c.options.Debug || c.options.DebugRequest || c.options.DebugResponse {
		c.debugPrintInteraction(interaction, data.Event.OperatorsResult)
	}

	// if event is not already matched, write it to output
	outputWriter := data.Output
	if outputWriter == nil {
		outputWriter = c.options.Output
	}
	progressClient := data.Progress
	if progressClient == nil {
		progressClient = c.options.Progress
	}
	issuesClient := data.IssuesClient
	if issuesClient == nil {
		issuesClient = c.options.IssuesClient
	}
	if !data.Event.InteractshMatched.Load() && writer.WriteResult(data.Event, outputWriter, progressClient, issuesClient) {
		data.Event.InteractshMatched.Store(true)
		c.matched.Store(true)
		if requestShouldStopAtFirstMatch(data) || c.options.StopAtFirstMatch {
			_ = c.matchedTemplates.SetWithExpire(eventHash(data.Event), true, defaultInteractionDuration)
		}
	}

	return true
}

func (c *Client) AlreadyMatched(data *RequestData) bool {
	c.initializeCaches()
	return c.matchedTemplates.Has(eventHash(data.Event))
}

// URL returns a new URL that can be interacted with
func (c *Client) URL() (string, error) {
	if c == nil {
		return "", ErrInteractshClientNotInitialized
	}
	// first time initialization. The error is kept on the client, not in a local:
	// every caller that waits for the initialization has to be told why it
	// failed, and a local is only set for the caller that ran it.
	c.Do(func() {
		c.initErr = c.poll()
	})
	if c.initErr != nil {
		// interactsh is switched off: poll reports the sentinel itself, and a
		// caller asking for a URL is told exactly that rather than a wrapper
		// around the sentinel, which carries no cause of its own.
		if c.initErr == ErrInteractshClientNotInitialized {
			return "", ErrInteractshClientNotInitialized
		}
		return "", errkit.Wrap(ErrInteractshClientNotInitialized, c.initErr.Error())
	}

	if c.interactsh == nil {
		return "", ErrInteractshClientNotInitialized
	}

	c.generated.Store(true)
	return c.interactsh.URL(), nil
}

// closeWaitPollInterval bounds how long close waits between checks for
// registrations that were matched and removed before their eviction deadline.
const closeWaitPollInterval = 100 * time.Millisecond

// waitForPending waits until minimumWait has passed and the pending
// registrations in ids with a per-request deadline are gone from the request
// cache or past their deadline. Each such registration is waited on at most
// until its own deadline.
func (c *Client) waitForPending(ids []string, minimumWait time.Duration) {
	var minimumUntil time.Time
	if minimumWait > 0 {
		minimumUntil = time.Now().Add(minimumWait)
	}
	for {
		now := time.Now()
		target := minimumUntil
		if c.requests != nil {
			for _, id := range ids {
				data, err := c.requests.Get(id)
				if err != nil || data == nil {
					continue
				}
				if data.deadline.After(target) {
					target = data.deadline
				}
			}
		}
		if !target.After(now) {
			return
		}
		delay := target.Sub(now)
		if delay > closeWaitPollInterval {
			delay = closeWaitPollInterval
		}
		time.Sleep(delay)
	}
}

// Close the interactsh clients after waiting for cooldown period and the
// eviction deadlines of pending registrations.
func (c *Client) Close() bool {
	if c == nil {
		return false
	}
	var ids []string
	if c.requests != nil {
		ids = c.requests.Keys(true)
	}
	minimumWait := time.Duration(0)
	if c.cooldownDuration > 0 && c.generated.Load() {
		minimumWait = c.cooldownDuration
	}
	c.waitForPending(ids, minimumWait)

	if c.interactsh != nil {
		_ = c.interactsh.StopPolling()
		_ = c.interactsh.Close()
	}

	if c.requests != nil {
		c.requests.Purge()
		c.interactions.Purge()
		c.matchedTemplates.Purge()
		c.interactshURLs.Purge()
	}

	return c.matched.Load()
}

// Replace replaces the default Interactsh URL placeholders with interactsh URLs.
func (c *Client) Replace(data string, interactshURLs []string) (string, []string) {
	for _, interactshURLMarker := range marker.FindInteractshURLMarkers(data) {
		if url, err := c.NewURLWithData(interactshURLMarker); err == nil {
			interactshURLs = append(interactshURLs, url)
			data = strings.Replace(data, interactshURLMarker, url, 1)
		}
	}
	return data, interactshURLs
}

// ReplaceWithMarker replaces custom regex matches with Interactsh URLs and appends them to interactshURLs.
func (c *Client) ReplaceWithMarker(data string, regex *regexp.Regexp, interactshURLs []string) (string, []string) {
	for _, interactshURLMarker := range regex.FindAllString(data, -1) {
		if url, err := c.NewURLWithData(interactshURLMarker); err == nil {
			interactshURLs = append(interactshURLs, url)
			data = strings.Replace(data, interactshURLMarker, url, 1)
		}
	}
	return data, interactshURLs
}

func (c *Client) NewURL() (string, error) {
	return c.NewURLWithData("")
}

func (c *Client) NewURLWithData(data string) (string, error) {
	url, err := c.URL()
	if err != nil {
		return "", err
	}
	if url == "" {
		return "", errors.New("empty interactsh url")
	}
	_ = c.interactshURLs.SetWithExpire(url, data, defaultInteractionDuration)
	return url, nil
}

// MakePlaceholders does placeholders for interact URLs and other data to a map
func (c *Client) MakePlaceholders(urls []string, data map[string]interface{}) {
	data["interactsh-server"] = c.getHostname()
	if len(urls) == 0 {
		return
	}
	c.initializeCaches()
	for _, url := range urls {
		if interactshURLMarker, err := c.interactshURLs.Get(url); interactshURLMarker != "" && err == nil {
			interactshMarker := markerName(interactshURLMarker)

			c.interactshURLs.Remove(url)

			data[interactshMarker] = url
			urlIndex := strings.Index(url, ".")
			if urlIndex == -1 {
				continue
			}
			data[strings.Replace(interactshMarker, "url", "id", 1)] = url[:urlIndex]
		}
	}
}

// markerName returns the variable name inside a raw {{name}} or URL-encoded
// %7B%7Bname%7D%7D marker.
func markerName(interactshURLMarker string) string {
	name := interactshURLMarker
	if len(name) >= 6 && strings.EqualFold(name[:6], "%7B%7B") {
		name = name[6:]
	} else {
		name = strings.TrimPrefix(name, "{{")
	}
	if len(name) >= 6 && strings.EqualFold(name[len(name)-6:], "%7D%7D") {
		return name[:len(name)-6]
	}
	return strings.TrimSuffix(name, "}}")
}

// MakeResultEventFunc is a result making function for nuclei
type MakeResultEventFunc func(wrapped *output.InternalWrappedEvent) []*output.ResultEvent

// RequestData contains data for a request event
type RequestData struct {
	MakeResultFunc MakeResultEventFunc
	Event          *output.InternalWrappedEvent
	Operators      *operators.Operators
	MatchFunc      operators.MatchFunc
	ExtractFunc    operators.ExtractFunc

	Parameter string
	Request   *retryablehttp.Request

	// Eviction overrides the client-wide Interactsh request cache TTL when > 0.
	// Used for per-template interactsh-eviction.
	Eviction time.Duration
	// deadline is when this registration is evicted from the request cache.
	deadline time.Time

	// These fields route delayed results back to the execution that registered
	// the request when the Interactsh client is shared concurrently.
	Output              output.Writer
	Progress            progress.Progress
	IssuesClient        reporting.Client
	FuzzParamsFrequency *frequency.Tracker
	Scope               *RequestScope
}

// removeBufferedInteraction drops the callback that just matched and keeps the
// rest queued for the URL. An earlier callback for the same URL that matched
// nothing is what a later registration of that URL is waiting for, so dropping
// the whole queue with it would lose it.
func (c *Client) removeBufferedInteraction(id string, matched *interactshTypes.Interaction) {
	c.bufferMu.Lock()
	defer c.bufferMu.Unlock()
	interactions, err := c.interactions.Get(id)
	if err != nil || interactions == nil {
		return
	}
	remaining := make([]*interactshTypes.Interaction, 0, len(interactions)-1)
	removed := false
	for _, interaction := range interactions {
		if !removed && interaction == matched {
			removed = true
			continue
		}
		remaining = append(remaining, interaction)
	}
	if !removed {
		return
	}
	if len(remaining) == 0 {
		c.interactions.Remove(id)
		return
	}
	_ = c.interactions.SetWithExpire(id, remaining, defaultInteractionDuration)
}

// RequestEvent is the event for a network request sent by nuclei.
func (c *Client) RequestEvent(interactshURLs []string, data *RequestData) {
	if len(interactshURLs) == 0 {
		return
	}
	c.initializeCaches()
	c.dropExpiredRequests()
	eviction := c.evictionFor(data)
	// Only a template's own eviction extends the wait on close.
	if data.Eviction > 0 {
		data.deadline = time.Now().Add(eviction)
	}
	for _, interactshURL := range interactshURLs {
		id := strings.TrimRight(strings.TrimSuffix(interactshURL, c.getHostname()), ".")

		if requestShouldStopAtFirstMatch(data) || c.options.StopAtFirstMatch {
			gotItem, err := c.matchedTemplates.Get(eventHash(data.Event))
			if gotItem && err == nil {
				break
			}
		}

		interactions, err := c.interactions.Get(id)
		if interactions != nil && err == nil {
			var matched *interactshTypes.Interaction
			for _, interaction := range interactions {
				if !data.Scope.beginCallback() {
					break
				}
				if c.processInteractionForRequest(interaction, data, false) {
					matched = interaction
					data.Scope.endCallback()
					break
				}
				data.Scope.endCallback()
			}
			if matched != nil {
				c.removeBufferedInteraction(id, matched)
			}
			// These interactions reached the poller before this request was
			// registered, so it had nowhere to route them and buffered them
			// here. They stay buffered: a request that is registered again
			// with more of its response, as a condition over several
			// requests does, has to be able to match them. The URL is
			// registered as well, whether or not one matched, so an
			// interaction that follows is correlated with this request instead
			// of being buffered with nothing left to read it.
			c.requestLifecycleMu.RLock()
			if data.Scope.track(id) {
				_ = c.requests.SetWithExpire(id, data, c.eviction)
			}
			c.requestLifecycleMu.RUnlock()
		} else {
			c.requestLifecycleMu.RLock()
			if data.Scope.track(id) {
				_ = c.requests.SetWithExpire(id, data, eviction)
			}
			c.requestLifecycleMu.RUnlock()
		}
	}
}

// evictionFor returns the request cache TTL for a RequestEvent.
// Per-request Eviction overrides the client-wide default when set.
func (c *Client) evictionFor(data *RequestData) time.Duration {
	if data != nil && data.Eviction > 0 {
		return data.Eviction
	}
	return c.eviction
}

// MaxEvictionSeconds is the largest eviction value in seconds that fits in a
// time.Duration.
const MaxEvictionSeconds = math.MaxInt64 / int64(time.Second)

// EvictionFromSeconds converts a template/CLI eviction value in seconds to a
// duration. Non-positive values mean "use the client default". Values above
// MaxEvictionSeconds are capped, so they cannot overflow to a negative duration.
func EvictionFromSeconds(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	if int64(seconds) > MaxEvictionSeconds {
		return time.Duration(MaxEvictionSeconds) * time.Second
	}
	return time.Duration(seconds) * time.Second
}

// dropExpiredRequests removes the registrations past their eviction deadline,
// at most once per poll interval.
//
// The cache drops an expired entry only when its key is read again or the LRU
// needs room, and the key of a target that never calls back is never read. So
// without this, a scan keeps the event of every OOB request, response body and
// full response included, until the cache is full: CacheSize times the response
// read size. An expired entry can no longer match anyway, since the poller's
// lookup drops it unprocessed.
func (c *Client) dropExpiredRequests() {
	now := time.Now().UnixNano()
	last := c.lastExpirySweep.Load()
	if now-last < int64(c.pollDuration) || !c.lastExpirySweep.CompareAndSwap(last, now) {
		return
	}

	// The write lock keeps a registration from being replaced between its
	// expiry check and its removal.
	c.requestLifecycleMu.Lock()
	defer c.requestLifecycleMu.Unlock()

	for _, id := range c.requests.Keys(false) {
		if !c.requests.Has(id) {
			c.requests.Remove(id)
		}
	}
}

// HasMatchers returns true if an operator has interactsh part
// matchers or extractors.
//
// Used by requests to show result or not depending on presence of interact.sh
// data part matchers.
func HasMatchers(op *operators.Operators) bool {
	if op == nil {
		return false
	}

	for _, matcher := range op.Matchers {
		for _, dsl := range matcher.DSL {
			if stringsutil.ContainsAnyI(dsl, "interactsh") {
				return true
			}
		}
		if stringsutil.HasPrefixI(matcher.Part, "interactsh") {
			return true
		}
	}
	for _, matcher := range op.Extractors {
		if stringsutil.HasPrefixI(matcher.Part, "interactsh") {
			return true
		}
	}
	return false
}

// HasMarkers checks if the text contains any syntax that asks Nuclei to
// generate an Interactsh URL. In addition to template markers, raw HTTP
// requests support the special @tls-sni annotation without braces.
func HasMarkers(data string) bool {
	return marker.HasInteractshURLMarker(data) || interactshSNIAnnotationRegex.MatchString(data)
}

func (c *Client) debugPrintInteraction(interaction *interactshTypes.Interaction, event *operators.Result) {
	builder := &bytes.Buffer{}

	switch interaction.Protocol {
	case "dns":
		builder.WriteString(formatInteractionHeader("DNS", interaction.FullId, interaction.RemoteAddress, interaction.Timestamp))
		if c.options.DebugRequest || c.options.Debug {
			builder.WriteString(formatInteractionMessage("DNS Request", interaction.RawRequest, event, c.options.NoColor))
		}
		if c.options.DebugResponse || c.options.Debug {
			builder.WriteString(formatInteractionMessage("DNS Response", interaction.RawResponse, event, c.options.NoColor))
		}
	case "http":
		builder.WriteString(formatInteractionHeader("HTTP", interaction.FullId, interaction.RemoteAddress, interaction.Timestamp))
		if c.options.DebugRequest || c.options.Debug {
			builder.WriteString(formatInteractionMessage("HTTP Request", interaction.RawRequest, event, c.options.NoColor))
		}
		if c.options.DebugResponse || c.options.Debug {
			builder.WriteString(formatInteractionMessage("HTTP Response", interaction.RawResponse, event, c.options.NoColor))
		}
	case "smtp":
		builder.WriteString(formatInteractionHeader("SMTP", interaction.FullId, interaction.RemoteAddress, interaction.Timestamp))
		if c.options.DebugRequest || c.options.Debug || c.options.DebugResponse {
			builder.WriteString(formatInteractionMessage("SMTP Interaction", interaction.RawRequest, event, c.options.NoColor))
		}
	case "ldap":
		builder.WriteString(formatInteractionHeader("LDAP", interaction.FullId, interaction.RemoteAddress, interaction.Timestamp))
		if c.options.DebugRequest || c.options.Debug || c.options.DebugResponse {
			builder.WriteString(formatInteractionMessage("LDAP Interaction", interaction.RawRequest, event, c.options.NoColor))
		}
	}
	_, _ = fmt.Fprint(os.Stderr, builder.String())
}

func formatInteractionHeader(protocol, ID, address string, at time.Time) string {
	return fmt.Sprintf("[%s] Received %s interaction from %s at %s", ID, protocol, address, at.Format("2006-01-02 15:04:05"))
}

func formatInteractionMessage(key, value string, event *operators.Result, noColor bool) string {
	value = responsehighlighter.Highlight(event, value, noColor, false)
	return fmt.Sprintf("\n------------\n%s\n------------\n\n%s\n\n", key, value)
}

func hash(internalEvent output.InternalEvent) string {
	templateId := internalEvent[templateIdAttribute].(string)
	host := internalEvent["host"].(string)
	return fmt.Sprintf("%s:%s", templateId, host)
}

func eventHash(event *output.InternalWrappedEvent) string {
	event.RLock()
	defer event.RUnlock()

	return hash(event.InternalEvent)
}

func (c *Client) getHostname() string {
	c.RLock()
	defer c.RUnlock()

	return c.hostname
}

func (c *Client) setHostname(hostname string) {
	c.Lock()
	defer c.Unlock()

	c.hostname = hostname
}

// GetHostname returns the configured interactsh server hostname.
func (c *Client) GetHostname() string {
	return c.getHostname()
}
