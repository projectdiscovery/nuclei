package httpapi

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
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
	addr        string
	config      *types.Options
	rateLimiter *ratelimit.Limiter
	// mu serializes requests: they read and write the shared options, and the
	// server handles each request on its own goroutine.
	mu sync.Mutex
	// rateLimit and rateLimitDuration describe what rateLimiter enforces.
	// They are kept here, not in config, which scan goroutines read.
	rateLimit         int
	rateLimitDuration time.Duration

	listener net.Listener
	server   *http.Server
	// loopback is set when the listener is bound to a loopback address.
	loopback bool
}

// maxSettingsBody bounds a PUT body; the settings are a few small fields.
const maxSettingsBody = 1 << 20

const readHeaderTimeout = 30 * time.Second

// New creates a new instance of Server. rateLimiter is the scan's global
// limiter, built from config.RateLimit and config.RateLimitDuration.
func New(addr string, config *types.Options, rateLimiter *ratelimit.Limiter) *Server {
	return &Server{
		addr:              addr,
		config:            config,
		rateLimiter:       rateLimiter,
		rateLimit:         config.RateLimit,
		rateLimitDuration: config.RateLimitDuration,
	}
}

// Listen binds the server to its address and sets up its routes.
func (s *Server) Listen() error {
	listener, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	s.loopback = ok && tcpAddr.IP.IsLoopback()
	s.listener = listener

	// A server owns its mux. Registering on the default mux panics the second
	// time a process starts a server, and would serve whatever else is
	// registered there, such as net/http/pprof.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/concurrency", s.handleConcurrency)
	s.server = &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
	return nil
}

// Addr returns the address the server is bound to.
func (s *Server) Addr() net.Addr {
	return s.listener.Addr()
}

// Loopback reports whether the server is bound to a loopback address. Only
// then does it accept changes to the settings.
func (s *Server) Loopback() bool {
	return s.loopback
}

// Serve handles requests until Close is called.
func (s *Server) Serve() error {
	if err := s.server.Serve(s.listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Close stops the server.
func (s *Server) Close() error {
	return s.server.Close()
}

// handleConcurrency routes the request based on its method to the appropriate handler.
func (s *Server) handleConcurrency(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch r.Method {
	case http.MethodGet:
		s.getSettings(w, r)
	case http.MethodPut:
		if reason := s.changeForbidden(r); reason != "" {
			http.Error(w, reason, http.StatusForbidden)
			return
		}
		s.updateSettings(w, r)
	default:
		http.Error(w, "Unsupported HTTP method", http.StatusMethodNotAllowed)
	}
}

// changeForbidden returns why r may not change the settings, or "" if it may.
// The API has no authentication, so changes are accepted only on a loopback
// listener from a loopback client. The Host check stops web pages that reach
// the listener through DNS rebinding.
func (s *Server) changeForbidden(r *http.Request) string {
	if !s.loopback {
		return "settings can only be changed when the api endpoint listens on a loopback address"
	}
	if !isLoopbackAddr(r.RemoteAddr) {
		return "settings can only be changed from a loopback address"
	}
	if !isLoopbackHost(r.Host) {
		return fmt.Sprintf("host %q is not allowed, use localhost or a loopback IP", r.Host)
	}
	return ""
}

// isLoopbackAddr reports whether hostport is a loopback IP and port.
func isLoopbackAddr(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// isLoopbackHost reports whether a Host header is localhost or a loopback IP,
// with or without a port.
func isLoopbackHost(host string) bool {
	if h, port, err := net.SplitHostPort(host); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// GetSettings handles GET requests and returns the current concurrency settings
func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	concurrencySettings := Concurrency{
		BulkSize:              s.config.BulkSize,
		Threads:               s.config.TemplateThreads,
		RateLimit:             s.rateLimit,
		RateLimitDuration:     s.rateLimitDuration.String(),
		PayloadConcurrency:    s.config.PayloadConcurrency,
		ProbeConcurrency:      s.config.ProbeConcurrency,
		JavascriptConcurrency: compiler.GetPoolingJsVmConcurrency(),
	}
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

	rateLimit, rateLimitDuration, err := s.requestedRate(newSettings)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if rateLimit != s.rateLimit || rateLimitDuration != s.rateLimitDuration {
		// Per-host limiters read the options when a host is first seen, and
		// the global limiter is unlimited, so a change would apply to some
		// hosts and not others.
		if s.config.PerHostRateLimit {
			http.Error(w, "rate_limit and rate_limit_duration cannot be changed with per-host rate limiting", http.StatusConflict)
			return
		}
		// A rate limit of 0 means the scan runs without one; the duration is
		// kept for when a limit is set.
		if rateLimit > 0 {
			if err := utils.UpdateRateLimiter(s.rateLimiter, s.rateLimit, s.rateLimitDuration, rateLimit, rateLimitDuration); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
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

	w.WriteHeader(http.StatusOK)
}

// requestedRate returns the rate a PUT asks for. A field that is absent, 0,
// or equal to the rate in effect keeps that part of the rate.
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
		if duration != rateLimitDuration {
			if duration <= 0 {
				return 0, 0, fmt.Errorf("rate_limit_duration must be positive, got %q", c.RateLimitDuration)
			}
			rateLimitDuration = duration
		}
	}
	return rateLimit, rateLimitDuration, nil
}
