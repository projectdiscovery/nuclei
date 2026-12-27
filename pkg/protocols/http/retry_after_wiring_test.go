package http

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/rawhttp"
	"github.com/stretchr/testify/require"
)

type contextKey string

// pipeServer answers HTTP/1.1 requests on in-memory pipe connections without
// binding a TCP port.
type pipeServer struct {
	t       *testing.T
	mu      sync.Mutex
	hits    int
	conns   []net.Conn
	respond func(hit int, requestLine string, body string) string
	wg      sync.WaitGroup
}

func newPipeServer(t *testing.T, respond func(hit int, requestLine string, body string) string) *pipeServer {
	s := &pipeServer{t: t, respond: respond}
	t.Cleanup(func() {
		s.mu.Lock()
		for _, conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *pipeServer) dial(string) (net.Conn, error) {
	client, server := net.Pipe()
	s.mu.Lock()
	s.conns = append(s.conns, client, server)
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { _ = server.Close() }()
		reader := bufio.NewReader(server)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			requestLine := strings.TrimRight(line, "\r\n")
			contentLength := 0
			for {
				header, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				trimmed := strings.TrimRight(header, "\r\n")
				if trimmed == "" {
					break
				}
				if parts := strings.SplitN(trimmed, ":", 2); len(parts) == 2 && strings.EqualFold(parts[0], "Content-Length") {
					for _, r := range strings.TrimSpace(parts[1]) {
						if r < '0' || r > '9' {
							break
						}
						contentLength = contentLength*10 + int(r-'0')
					}
				}
			}
			body := make([]byte, contentLength)
			if _, err := reader.Read(body); err != nil && contentLength > 0 {
				return
			}
			s.mu.Lock()
			s.hits++
			hit := s.hits
			s.mu.Unlock()
			if _, err := server.Write([]byte(s.respond(hit, requestLine, string(body)))); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func (s *pipeServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

func TestPipelineRawRequestRetriesWithRetryAfter(t *testing.T) {
	testPipelineRawRequestRetriesWithRetryAfter(t, nil)
}

// The queue scheduler's limit can't resend a pipelined request, so the
// Retry-After loop still does.
func TestPipelineRawRequestRetriesWithRetryAfterUnderHostLimit(t *testing.T) {
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 4, DefaultPause: 50 * time.Millisecond, MaxPause: 100 * time.Millisecond})
	testPipelineRawRequestRetriesWithRetryAfter(t, limit)
	require.Equal(t, uint64(1), limit.Stats().Throttled, "the refused answer reaches the host limit")
}

func testPipelineRawRequestRetriesWithRetryAfter(t *testing.T, hostLimit *hostlimit.Controller) {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = 1
	options.RateLimit = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "pipeline-retry-after",
		Raw:        []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"},
		Pipeline:   true,
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.QueueHostLimit = hostLimit
	require.NoError(t, request.Compile(executerOpts))

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(context.Background(), "http://pipe-retry.test")
	generated, err := generator.Make(context.Background(), input, inputData, payloads, map[string]interface{}{})
	require.NoError(t, err)

	server := newPipeServer(t, func(hit int, _ string, _ string) string {
		if hit == 1 {
			return "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 9\r\n\r\nslow down"
		}
		return "HTTP/1.1 200 OK\r\nContent-Length: " + itoa(len(rateLimitPage)) + "\r\n\r\n" + rateLimitPage
	})
	generated.pipelinedClient = rawhttp.NewPipelineClient(rawhttp.PipelineOptions{
		Dialer:              server.dial,
		Host:                "pipe-retry.test:80",
		Timeout:             2 * time.Second,
		MaxConnections:      1,
		MaxPendingRequests:  1,
		AutomaticHostHeader: true,
	})

	var matched bool
	err = request.executeRequest(input, generated, make(output.InternalEvent), false, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
		}
	}, 0)
	require.NoError(t, err)
	require.True(t, matched, "the pipeline request has to be sent again after the Retry-After wait")
	require.Equal(t, 2, server.count())
}

func TestPipelineRequestResendSendsWholeBody(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = 1
	options.RateLimit = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "pipeline-body-retry-after",
		Raw:        []string{"POST / HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: 11\r\n\r\nuser=root&a"},
		Pipeline:   true,
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(context.Background(), "http://pipe-body.test")
	generated, err := generator.Make(context.Background(), input, inputData, payloads, map[string]interface{}{})
	require.NoError(t, err)
	// The Dor branch handles generated retryable requests; keep rawRequest nil
	// and give it a request carrying the payload.
	require.NotNil(t, generated.request)
	generated.rawRequest = nil

	var mu sync.Mutex
	var bodies []string
	server := newPipeServer(t, func(hit int, _ string, body string) string {
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		if hit == 1 {
			return "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 9\r\n\r\nslow down"
		}
		return "HTTP/1.1 200 OK\r\nContent-Length: " + itoa(len(rateLimitPage)) + "\r\n\r\n" + rateLimitPage
	})
	generated.pipelinedClient = rawhttp.NewPipelineClient(rawhttp.PipelineOptions{
		Dialer:              server.dial,
		Host:                "pipe-body.test:80",
		Timeout:             2 * time.Second,
		MaxConnections:      1,
		MaxPendingRequests:  1,
		AutomaticHostHeader: true,
	})

	require.NoError(t, generated.request.SetBodyString("user=root&a"))
	var matched bool
	err = request.executeRequest(input, generated, make(output.InternalEvent), false, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
		}
	}, 0)
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, 2, server.count())
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"user=root&a", "user=root&a"}, bodies, "the resend has to send the whole payload again")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestMakeReservedBuildsRequestWithInputContext(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:     "make-reserved-context",
		Path:   []string{"{{BaseURL}}/"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(context.Background(), "http://wait-ctx.test")
	waitCtx := context.WithValue(context.Background(), contextKey("stage"), "wait")
	generated, reservation, err := request.makeReserved(waitCtx, generator, input, inputData, payloads, nil)
	require.NoError(t, err)
	reservation.done()

	require.NotNil(t, generated.request)
	require.Nil(t, generated.request.Context().Value(contextKey("stage")),
		"the built request keeps the input context, not the one its waits ran on")
	// fillRequest marks the User-Agent it picked on the request's context, so
	// compare what the context governs, not its identity
	require.Nil(t, generated.request.Context().Done(),
		"the request is built on the input's context")
	require.NoError(t, generated.request.Context().Err())
	// The wait context still governs the wait itself; see
	// TestReserveBodyQueuesBuildsOnLearnedSize for the timeout that proves it.
}
