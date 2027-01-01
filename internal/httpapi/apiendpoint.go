package httpapi

import (
	"fmt"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/ratelimit"
)

type Concurrency struct {
	BulkSize              int    `json:"bulk_size"`
	Threads               int    `json:"threads"`
	RateLimit             int    `json:"rate_limit"`
	RateLimitDuration     string `json:"rate_limit_duration"`
	PayloadConcurrency    int    `json:"payload_concurrency"`
	ProbeConcurrency      int    `json:"probe_concurrency"`
	JavascriptConcurrency int    `json:"javascript_concurrency"`
}

// Server represents the HTTP server that handles the concurrency settings endpoints.
type Server struct {
	addr   string
	config *types.Options
	// mu serializes requests: they read and write the shared options, and the
	// server handles each request on its own goroutine.
	mu sync.Mutex
	// rateLimiter is the scan's global limiter, nil until SetRateLimiter.
	// rateLimit and rateLimitDuration describe what it enforces. They are
	// kept here, not in config, which scan goroutines read.
	rateLimiter       *ratelimit.Limiter
	rateLimit         int
	rateLimitDuration time.Duration
}

// maxSettingsBody bounds a PUT body; the settings are a few small fields.
const maxSettingsBody = 1 << 20

// New creates a new instance of Server.
func New(addr string, config *types.Options) *Server {
	return &Server{
		addr:              addr,
		config:            config,
		rateLimit:         config.RateLimit,
		rateLimitDuration: config.RateLimitDuration,
	}
}

// SetRateLimiter gives the server the scan's global limiter, built from
// config.RateLimit and config.RateLimitDuration as they are now. Until it is
// called, a PUT that changes the rate gets 503.
func (s *Server) SetRateLimiter(rateLimiter *ratelimit.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rateLimiter = rateLimiter
	s.rateLimit = s.config.RateLimit
	s.rateLimitDuration = s.config.RateLimitDuration
}

// Start initializes the server and its routes, then starts listening on the specified address.
func (s *Server) Start() error {
	// A server owns its mux. Registering on the default mux panics the second
	// time a process starts a server.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/concurrency", s.handleConcurrency)
	if err := http.ListenAndServe(s.addr, mux); err != nil {
		return err
	}
	return nil
}

// handleConcurrency routes the request based on its method to the appropriate handler.
// The handlers hold s.mu only around reading and changing the settings, never while
// reading a request body or writing a response, so a slow client cannot hold it and
// with it SetRateLimiter, which the scan calls while it starts.
func (s *Server) handleConcurrency(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getSettings(w, r)
	case http.MethodPut:
		s.updateSettings(w, r)
	default:
		http.Error(w, "Unsupported HTTP method", http.StatusMethodNotAllowed)
	}
}

// GetSettings handles GET requests and returns the current concurrency settings
func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	concurrencySettings := Concurrency{
		BulkSize:              s.config.BulkSize,
		Threads:               s.config.TemplateThreads,
		RateLimit:             s.rateLimit,
		RateLimitDuration:     s.rateLimitDuration.String(),
		PayloadConcurrency:    s.config.PayloadConcurrency,
		ProbeConcurrency:      s.config.ProbeConcurrency,
		JavascriptConcurrency: compiler.GetPoolingJsVmConcurrency(),
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(concurrencySettings); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// UpdateSettings handles PUT requests to update the concurrency settings
func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) {
	var newSettings Concurrency
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSettingsBody)).Decode(&newSettings); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	status, message := s.applySettings(newSettings)
	s.mu.Unlock()
	if status != http.StatusOK {
		http.Error(w, message, status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// applySettings validates and applies a decoded PUT. The caller holds s.mu. It
// returns the response status and, for an error, its message.
func (s *Server) applySettings(newSettings Concurrency) (int, string) {
	rateLimit, rateLimitDuration, err := s.requestedRate(newSettings)
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	if rateLimit != s.rateLimit || rateLimitDuration != s.rateLimitDuration {
		// Per-host limiters read the options when a host is first seen, and
		// the global limiter is unlimited, so a change would apply to some
		// hosts and not others.
		if s.config.PerHostRateLimit {
			return http.StatusConflict, "rate_limit and rate_limit_duration cannot be changed with per-host rate limiting"
		}
		if s.rateLimiter == nil {
			return http.StatusServiceUnavailable, "rate_limit and rate_limit_duration cannot be changed before the scan has set up its rate limiter, retry shortly"
		}
		// A rate limit of 0 means the scan runs without one; the duration is
		// kept for when a limit is set.
		if rateLimit > 0 {
			if err := utils.UpdateRateLimiter(s.rateLimiter, s.rateLimit, s.rateLimitDuration, rateLimit, rateLimitDuration); err != nil {
				return http.StatusBadRequest, err.Error()
			}
		}
		s.rateLimit, s.rateLimitDuration = rateLimit, rateLimitDuration
	}

	if newSettings.BulkSize > 0 {
		s.config.BulkSize = newSettings.BulkSize
	}
	if newSettings.Threads > 0 {
		s.config.TemplateThreads = newSettings.Threads
	}
	if newSettings.PayloadConcurrency > 0 {
		s.config.PayloadConcurrency = newSettings.PayloadConcurrency
	}
	if newSettings.ProbeConcurrency > 0 {
		s.config.ProbeConcurrency = newSettings.ProbeConcurrency
	}
	if newSettings.JavascriptConcurrency > 0 {
		compiler.SetPoolingJsVmConcurrency(newSettings.JavascriptConcurrency)
		s.config.JsConcurrency = newSettings.JavascriptConcurrency // no-op on speed change
	}
	return http.StatusOK, ""
}

// requestedRate returns the rate a PUT asks for. An absent field or a
// rate_limit of 0 keeps that part of the rate in effect.
func (s *Server) requestedRate(c Concurrency) (int, time.Duration, error) {
	rateLimit, rateLimitDuration := s.rateLimit, s.rateLimitDuration
	if c.RateLimit < 0 || int64(c.RateLimit) > math.MaxUint32 {
		return 0, 0, fmt.Errorf("rate_limit must be between 1 and %d, or 0 to keep the current one, got %d", uint32(math.MaxUint32), c.RateLimit)
	}
	if c.RateLimit > 0 {
		rateLimit = c.RateLimit
	}
	if c.RateLimitDuration != "" {
		duration, err := time.ParseDuration(c.RateLimitDuration)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid rate_limit_duration %q: %w", c.RateLimitDuration, err)
		}
		if duration < 0 || (duration == 0 && s.rateLimitDuration != 0) {
			return 0, 0, fmt.Errorf("rate_limit_duration must be positive, got %q", c.RateLimitDuration)
		}
		rateLimitDuration = duration
	}
	if c.RateLimit > 0 && rateLimitDuration <= 0 {
		return 0, 0, fmt.Errorf("rate_limit_duration must be positive when rate_limit is set")
	}
	return rateLimit, rateLimitDuration, nil
}
