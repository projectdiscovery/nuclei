package hosterrorscache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"syscall"
	"testing"

	fdutils "github.com/projectdiscovery/fastdialer/fastdialer/utils"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialFailure returns the error fastdialer returns when the first dial to an
// address fails with cause.
func dialFailure(cause error) error {
	return errkit.Append(fdutils.ErrPortClosedOrFiltered, &net.OpError{Op: "dial", Net: "tcp", Err: cause})
}

// httpFailure returns the error net/http and retryablehttp return for a
// request to rawURL that failed with cause.
func httpFailure(rawURL string, cause error) error {
	return fmt.Errorf("GET %s giving up after 1 attempts: %w", rawURL, &url.Error{Op: "Get", URL: rawURL, Err: cause})
}

// timeoutError is a net.Error that timed out.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// The error shapes below are the ones nuclei's http stack returns for each
// failure (see TestHostErrorClassificationOfRealFailures in the http
// package).
func TestClassify(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, []string{"custom tracked failure"})
	tests := []struct {
		name string
		err  error
		want failure
	}{
		{"success", nil, notCounted},
		{"refused", dialFailure(syscall.ECONNREFUSED), permanent},
		{"no route to host", dialFailure(syscall.EHOSTUNREACH), permanent},
		{"refused on windows", dialFailure(errors.New("connectex: No connection could be made because the target machine actively refused it.")), permanent},
		{"no route on windows", dialFailure(errors.New("connectex: A socket operation was attempted to an unreachable host.")), permanent},
		{"name doesn't resolve", errkit.New("no address found for host").SetKind(errkit.ErrKindNetworkPermanent), permanent},

		// fastdialer wraps these as "port closed or filtered" too
		{"first dial timed out", dialFailure(timeoutError{}), counted},
		{"out of file descriptors", dialFailure(os.NewSyscallError("socket", syscall.EMFILE)), notCounted},
		{"out of local ports", dialFailure(os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)), notCounted},
		{"out of file descriptors, as text", errors.New(`cause="port closed or filtered" chain="too many open files"`), notCounted},

		// accepted, then closed without an answer
		{"dropped over http or tls", httpFailure("https://h/x", io.EOF), counted},
		{"dropped mid answer", httpFailure("https://h/x", io.ErrUnexpectedEOF), counted},
		{"broken pipe", httpFailure("https://h/x", errors.New("write tcp 1.2.3.4:1->5.6.7.8:443: write: broken pipe")), counted},
		{"server closed connection", errors.New("net/http: server closed connection before response"), counted},
		{"keep-alive race", errors.New("http: server closed idle connection"), notCounted},

		{"reset", httpFailure("http://h/x", errors.New("read tcp 1.2.3.4:1->5.6.7.8:80: read: connection reset by peer")), counted},
		{"reset on windows", httpFailure("http://h/x", errors.New("read tcp 1.2.3.4:1->5.6.7.8:80: wsarecv: An existing connection was forcibly closed by the remote host.")), counted},
		{"no response headers in time", errors.New("net/http: timeout awaiting response headers"), counted},
		{"temporary", errkit.New("timeout").SetKind(errkit.ErrKindNetworkTemporary), counted},
		{"tracked by -track-error", errors.New("custom tracked failure"), counted},

		// a raw request may be malformed on purpose; the server closing on
		// it says nothing about the host
		{"raw request closed", errors.New("ReadStatusLine: EOF"), notCounted},
		{"raw request reset", errors.New("ReadStatusLine: read tcp 1.2.3.4:1->5.6.7.8:80: read: connection reset by peer"), notCounted},
		{"raw request reset on windows", errors.New("ReadStatusLine: read tcp 1.2.3.4:1->5.6.7.8:80: wsarecv: An existing connection was forcibly closed by the remote host."), notCounted},
		{"raw request timed out", errors.New("ReadStatusLine: read tcp 1.2.3.4:1->5.6.7.8:80: i/o timeout"), counted},

		{"cancelled", httpFailure("http://h/x", context.Canceled), notCounted},
		{"unrelated", errors.New("could not parse template"), notCounted},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, cache.classify("http", test.err))
		})
	}
	assert.Equal(t, notCounted, cache.classify("network", dialFailure(syscall.ECONNREFUSED)), "only http failures are counted")
}

// Running out of file descriptors while dialing used to mark a healthy host
// permanently unresponsive after a single failure.
func TestLocalResourceFailureDoesNotSkipTheHost(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs("https://healthy.example")
	err := dialFailure(os.NewSyscallError("socket", syscall.EMFILE))
	for range 10 {
		cache.MarkFailedOrRemove(protoType, ctx, err)
	}
	assert.False(t, cache.Check(protoType, ctx))
	assert.False(t, cache.IsPermanentErr(ctx, err))
}

// A first dial that times out counts like any timeout: the host is skipped
// only after MaxHostError of them in a row, not after the first.
func TestDialTimeoutIsNotPermanent(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs("54.175.255.193:443")
	err := dialFailure(timeoutError{})
	cache.MarkFailedOrRemove(protoType, ctx, err)
	assert.False(t, cache.Check(protoType, ctx), "skipped after one timeout")
	assert.False(t, cache.IsPermanentErr(ctx, err))
	cache.MarkFailedOrRemove(protoType, ctx, err)
	cache.MarkFailedOrRemove(protoType, ctx, err)
	assert.True(t, cache.Check(protoType, ctx), "skipped after MaxHostError timeouts")
}

// A refused connection still skips the host at once.
func TestRefusedIsPermanent(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs("http://closed.example:81")
	err := dialFailure(syscall.ECONNREFUSED)
	cache.MarkFailedOrRemove(protoType, ctx, err)
	assert.True(t, cache.Check(protoType, ctx))
	assert.True(t, cache.IsPermanentErr(ctx, err))
}

// A host that accepts every connection and closes it without answering is
// skipped after MaxHostError requests in a row; an answer in between starts
// the count again.
func TestDroppedConnectionsSkipTheHost(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs("https://drops.example")
	err := httpFailure("https://drops.example/x", io.EOF)

	cache.MarkFailedOrRemove(protoType, ctx, err)
	cache.MarkFailedOrRemove(protoType, ctx, err)
	cache.MarkFailedOrRemove(protoType, ctx, nil)
	cache.MarkFailedOrRemove(protoType, ctx, err)
	cache.MarkFailedOrRemove(protoType, ctx, err)
	require.False(t, cache.Check(protoType, ctx), "an answer in between resets the count")

	cache.MarkFailedOrRemove(protoType, ctx, err)
	assert.True(t, cache.Check(protoType, ctx))
	assert.False(t, cache.IsPermanentErr(ctx, err), "a drop is never permanent")
}
