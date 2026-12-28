package network

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	contextargs "github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// TestConnReadNWithTimeoutCollectsSplitSegments covers the read itself: a reply
// that arrives in two writes is collected, where one Read would return only the
// first piece and the matcher would never see the whole of it.
func TestConnReadNWithTimeoutCollectsSplitSegments(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	go func() {
		_, _ = server.Write([]byte("po"))
		time.Sleep(50 * time.Millisecond)
		_, _ = server.Write([]byte("ng"))
	}()

	read, err := ConnReadNWithTimeout(client, 1024, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, "pong", string(read), "a reply split across two writes has to be read whole")
}

// TestConnReadNWithTimeoutReturnsWhatASilentPeerSent keeps the idle window from
// becoming a hang: a peer that sends half a reply and then says nothing returns
// what it sent well inside the step's timeout.
func TestConnReadNWithTimeoutReturnsWhatASilentPeerSent(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	go func() {
		_, _ = server.Write([]byte("po"))
		time.Sleep(2 * time.Second)
	}()

	start := time.Now()
	read, err := ConnReadNWithTimeout(client, 1024, 3*time.Second)
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.Equal(t, "po", string(read), "the bytes the peer sent are still returned")
	require.Less(t, elapsed, time.Second, "a silent peer must not hold the step for its whole timeout")
}

// TestNetworkMatchesASplitReply is the template-level half: the same request
// that matches a reply written in one call has to match it when the service
// writes it in two pieces with a pause between them.
func TestNetworkMatchesASplitReply(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	// A listener that answers "pong" in two writes, the way a service that
	// computes its banner in parts does.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buffer := make([]byte, 1024)
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte("po"))
		time.Sleep(100 * time.Millisecond)
		_, _ = conn.Write([]byte("ng\r\n"))
	}()

	templateID := "testing-network-split-reply"
	request := &Request{
		ID:       templateID,
		Address:  []string{listener.Addr().String()},
		ReadSize: 1024,
		Inputs:   []*Input{{Data: "ping\r\n"}},
		Matchers: []*matchers.Matcher{{
			Part:  "data",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"pong"},
		}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	matched := 0
	ctxArgs := contextargs.NewWithInput(context.Background(), "127.0.0.1")
	callback := func(event *output.InternalWrappedEvent) {
		if event != nil && event.HasOperatorResult() {
			matched++
		}
	}
	metadata, previous := make(output.InternalEvent), make(output.InternalEvent)
	require.NoError(t, request.ExecuteWithResults(ctxArgs, metadata, previous, callback))

	require.Equal(t, 1, matched, "a reply the service split in two still has to match")
}
