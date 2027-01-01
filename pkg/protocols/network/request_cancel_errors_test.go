package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A dial that ends on a cancelled scan is a net.OpError, which counts as a
// connection error. It is still not a request error.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestCancelledDialEmitsNoErrorEvent(t *testing.T) {
	for _, errorKind := range []string{"any", "connection"} {
		t.Run(errorKind, func(t *testing.T) {
			request := &Request{
				Address: []string{addressTemplate},
				Inputs:  []*Input{{Data: pingData}},
				Operators: operators.Operators{Matchers: []*matchers.Matcher{{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
					Errors: []string{errorKind},
				}}},
			}
			compileWithCache(t, request)

			dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}
			var events int
			request.emitErrorEvent(func(*output.InternalWrappedEvent) { events++ },
				dialErr, "127.0.0.1:1", "127.0.0.1:1", nil, nil, "", nil)

			require.Zero(t, events)

			timeoutErr := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
			request.emitErrorEvent(func(*output.InternalWrappedEvent) { events++ },
				timeoutErr, "127.0.0.1:1", "127.0.0.1:1", nil, nil, "", nil)
			require.Equal(t, 1, events, "a real deadline still reaches the matcher")
		})
	}
}

// A request that ends because the scan is cancelled is not a request error: an
// error matcher must not report it, whatever it asks for.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestErrorMatcherIgnoresCancelledScan(t *testing.T) {
	for _, tc := range []struct {
		errorKind string
		cancelAt  time.Duration
	}{
		{"any", 0},
		{"connection", 0},
		{"any", 200 * time.Millisecond},
		{"connection", 200 * time.Millisecond},
	} {
		errorKind, cancelAt := tc.errorKind, tc.cancelAt
		t.Run(errorKind+"/"+cancelAt.String(), func(t *testing.T) {
			address := listenAnswering(t, "", true)
			request := &Request{
				Address: []string{addressTemplate},
				Inputs:  []*Input{{Data: pingData, Read: readBytes}},
				Operators: operators.Operators{Matchers: []*matchers.Matcher{{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
					Errors: []string{errorKind},
				}}},
			}
			compileWithCache(t, request)

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			if cancelAt == 0 {
				cancel()
			} else {
				time.AfterFunc(cancelAt, cancel)
			}

			var events int
			err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, address), output.InternalEvent{}, output.InternalEvent{},
				func(e *output.InternalWrappedEvent) {
					if e.OperatorsResult != nil && e.OperatorsResult.Matched {
						events++
					}
				})

			require.Error(t, err)
			require.Zero(t, events, "a cancelled request is not a request error")
		})
	}
}
