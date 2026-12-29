package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// ownerRecorder keeps what each registration names, and registers it on the
// client it wraps.
type ownerRecorder struct {
	interactsh.IClient

	mu     sync.Mutex
	inputs []string
	owners []*contextargs.InteractionOwner
}

func (r *ownerRecorder) RequestEvent(urls []string, data *interactsh.RequestData) {
	r.mu.Lock()
	r.inputs = append(r.inputs, data.Input)
	r.owners = append(r.owners, data.Owner)
	r.mu.Unlock()
	r.IClient.RequestEvent(urls, data)
}

// A request cancelled after it sent an interaction url is registered so a late
// callback still matches. The result that callback writes names the template
// and the host like any other network result.
func TestCancelledInteractshRequestReportsTheTemplate(t *testing.T) {
	const correlationID = "c0ffee00c0ffee00c0ff"

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	sent := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		sent <- strings.TrimSpace(string(buf[:n]))
		<-t.Context().Done()
	}()

	feedPath := filepath.Join(t.TempDir(), "feed.jsonl")
	require.NoError(t, os.WriteFile(feedPath, nil, 0o600))

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "cancelled-oob",
		Info: model.Info{Name: "cancelled oob"},
	})
	results := make(chan *output.ResultEvent, 1)
	executerOpts.Output.(*testutils.MockOutputWriter).WriteCallback = func(event *output.ResultEvent) {
		results <- event
	}
	clientOptions := interactsh.DefaultOptions(executerOpts.Output, nil, executerOpts.Progress)
	clientOptions.FeedPath = feedPath
	clientOptions.CorrelationID = correlationID
	clientOptions.Domain = "oob.example"
	clientOptions.PollDuration = 10 * time.Millisecond
	clientOptions.CooldownPeriod = 0
	client, err := interactsh.New(clientOptions)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	recorder := &ownerRecorder{IClient: client}
	executerOpts.Interactsh = recorder

	request := &Request{
		ID:      t.Name(),
		Address: []string{"{{Hostname}}"},
		Inputs:  []*Input{{Data: "{{interactsh-url}}\n", Read: 4}},
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Part:  "interactsh_protocol",
			Words: []string{"dns"},
		}},
	}
	require.NoError(t, request.Compile(executerOpts))
	request.options.Options.SetTimeouts(&types.Timeouts{TcpReadTimeout: time.Second})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	address := listener.Addr().String()
	done := make(chan error, 1)
	owner := &contextargs.InteractionOwner{ResumeKey: "cancelled-oob", Index: 2}
	go func() {
		input := contextargs.NewWithInput(ctx, address)
		input.InteractionOwner = owner
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	var url string
	select {
	case url = <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not receive the request")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(8 * time.Second):
		t.Fatal("the request did not end with the scan")
	}
	recorder.mu.Lock()
	require.Equal(t, []string{address}, recorder.inputs, "the cancelled request was registered without its input")
	require.Equal(t, []*contextargs.InteractionOwner{owner}, recorder.owners, "the cancelled request was registered without its owner")
	recorder.mu.Unlock()

	label := strings.TrimSuffix(url, ".oob.example")
	line, err := json.Marshal(interactshTypes.Interaction{
		Protocol:      "dns",
		UniqueID:      label,
		FullId:        label,
		RawRequest:    "dns request",
		RemoteAddress: "203.0.113.7",
		Timestamp:     time.Now(),
	})
	require.NoError(t, err)
	file, err := os.OpenFile(feedPath, os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = file.Write(append(line, '\n'))
	require.NoError(t, err)
	require.NoError(t, file.Close())

	select {
	case result := <-results:
		require.Equal(t, "cancelled-oob", result.TemplateID)
		require.Equal(t, "cancelled oob", result.Info.Name)
		require.Equal(t, "tcp", result.Type)
		require.Equal(t, "127.0.0.1", result.Host)
		require.Equal(t, address, result.Matched)
	case <-time.After(5 * time.Second):
		t.Fatal("the callback produced no result")
	}
}
