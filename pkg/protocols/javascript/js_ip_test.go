package javascript_test

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestIPForIPv6Targets checks the ip a javascript result reports for IPv4,
// IPv6, and hostname targets, with and without a scheme or port.
func TestIPForIPv6Targets(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// the js libraries read the execution id from the runtime, and a dial is
	// only recorded when it has one
	options.ExecutionId = "javascript-ip"
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	// A listener the script can dial, so the dialer history holds an entry for
	// the hostname the input names.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	dialTarget := fmt.Sprintf("http://localhost:%d/", port)
	dialScript := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'localhost:%d');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)
	idnDialScript := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'bücher.example:%d:127.0.0.1');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)

	tests := []struct {
		name    string
		input   string
		want    string
		wantIP  bool
		skipWin bool
		script  string
	}{
		{name: "ipv6 with a port", input: "http://[::1]:8080/", want: "::1"},
		{name: "ipv6 url without a port", input: "http://[::1]/", want: "::1"},
		{name: "bracketed ipv6", input: "[::1]", want: "::1"},
		{name: "bare ipv6", input: "::1", want: "::1"},
		{name: "ipv4 with a port", input: "http://127.0.0.1:8080/", want: "127.0.0.1"},
		{name: "ipv4 without a port", input: "127.0.0.1", want: "127.0.0.1"},
		// a URL target is not resolved: the ip comes from a dial the script
		// made, so a target it never dialed has none
		{name: "url target is not resolved", input: "http://localhost:8080/", want: ""},
		// a bare host keeps the dns fallback this block was written for. The
		// windows runner answers localhost through neither its hosts file nor
		// its resolvers, so neither the fallback nor the dial has anything to
		// report there.
		{name: "bare host is resolved", input: "localhost", wantIP: true, skipWin: true},
		// the ip of a URL target is the address the script dialed, not the
		// name it dialed by
		{name: "url target reports the dialed address", input: dialTarget, want: "127.0.0.1", script: dialScript, skipWin: true},
		{name: "non-http scheme reports the dialed address", input: "ldap://localhost:8080/", want: "127.0.0.1", script: dialScript, skipWin: true},
		{name: "idn host reports the dialed address", input: fmt.Sprintf("http://bücher.example:%d/", port), want: "127.0.0.1", script: idnDialScript},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("the windows runner does not resolve localhost")
			}

			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true

			code := tt.script
			if code == "" {
				code = "function run() { return { success: true, response: \"ok\" }; }\nrun();"
			}
			request := &javascript.Request{Code: code}
			require.NoError(t, request.Compile(executorOptions))

			var got output.InternalEvent
			target := contextargs.NewWithInput(context.Background(), tt.input)
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			}))
			t.Logf("input=%s Host=%v Hostname=%v ip=%v", tt.input, got["Host"], got["Hostname"], got["ip"])
			if tt.wantIP {
				require.NotEmpty(t, got["ip"])
				return
			}
			require.Equal(t, tt.want, got["ip"])
		})
	}
}

func TestIPForBareHostAndURLTargets(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantIP  bool
		args    map[string]interface{}
		skipWin bool
	}{
		// scheme-less targets with a path keep the dns fallback they had before
		{name: "host with port and path is resolved", input: "localhost:8080/path", wantIP: true, skipWin: true},
		{name: "host with port and slash is resolved", input: "localhost:8080/", wantIP: true, skipWin: true},
		{name: "bare host is resolved", input: "localhost", wantIP: true, skipWin: true},
		// a scheme inside the path or query does not make the target a URL, so
		// the dns fallback still runs for the host the input names
		{name: "scheme in a query is not a url target", input: "localhost/redirect?url=http://example.com", wantIP: true, skipWin: true},
		// a URL target is not resolved even after a template port rewrites it
		{name: "url target with template port is not resolved", input: "https://localhost:8080/", want: "", args: map[string]interface{}{"Port": "443"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("the windows runner does not resolve localhost")
			}

			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			testutils.Init(options)
			t.Cleanup(func() {
				testutils.Cleanup(options)
			})

			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true

			request := &javascript.Request{
				Code: "function run() { return { success: true, response: \"ok\" }; }\nrun();",
				Args: tt.args,
			}
			require.NoError(t, request.Compile(executorOptions))

			var got output.InternalEvent
			target := contextargs.NewWithInput(context.Background(), tt.input)
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			}))
			if tt.wantIP {
				require.NotEmpty(t, got["ip"])
				return
			}
			require.Equal(t, tt.want, got["ip"])
		})
	}
}

// TestIPKeepsDialedIP checks that the dns fallback does not replace an ip the
// script already dialed.
func TestIPKeepsDialedIP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("127.0.0.2 is not available on windows")
	}

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not available: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	dialScript := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'localhost:%d:127.0.0.2');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	request := &javascript.Request{Code: dialScript}
	require.NoError(t, request.Compile(executorOptions))

	var got output.InternalEvent
	target := contextargs.NewWithInput(context.Background(), "localhost")
	require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
		got = event.InternalEvent
	}))
	require.Equal(t, "127.0.0.2", got["ip"])
}

// TestURLTargetReportsOnlyItsOwnDial covers a url target whose script makes no
// dial. The dialer history is keyed by hostname and shared across the execution,
// so an address another script recorded for the same host must not become this
// event's ip.
func TestURLTargetReportsOnlyItsOwnDial(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("127.0.0.2 is not available on windows")
	}

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not available: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	// The first script dials localhost, which records its address in the history
	// the whole execution shares.
	dialScript := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'localhost:%d:127.0.0.2');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)
	dialRequest := &javascript.Request{Code: dialScript}
	require.NoError(t, dialRequest.Compile(executorOptions))
	require.NoError(t, dialRequest.ExecuteWithResults(contextargs.NewWithInput(context.Background(), "localhost"), nil, nil, func(*output.InternalWrappedEvent) {}))

	// The second script dials nothing, so its url target has no address of its
	// own to report.
	quietScript := `function run() { return { success: true, response: "ok" }; }
run();`
	quietRequest := &javascript.Request{Code: quietScript}
	require.NoError(t, quietRequest.Compile(executorOptions))

	var got output.InternalEvent
	require.NoError(t, quietRequest.ExecuteWithResults(contextargs.NewWithInput(context.Background(), fmt.Sprintf("http://localhost:%d/", port)), nil, nil, func(event *output.InternalWrappedEvent) {
		got = event.InternalEvent
	}))
	require.Empty(t, got["ip"], "a url target reports only the address its own script dialed")
}

// TestURLTargetIgnoresADialToAnotherHost covers a url target whose script dials
// an unrelated address before the host the input names: the event reports the
// address of the input's own host, not the first dial the script made.
func TestURLTargetIgnoresADialToAnotherHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("127.0.0.2 is not available on windows")
	}

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	other, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not available: %v", err)
	}
	t.Cleanup(func() { _ = other.Close() })
	go func() {
		for {
			conn, acceptErr := other.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		for {
			conn, acceptErr := target.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	otherPort := other.Addr().(*net.TCPAddr).Port
	targetPort := target.Addr().(*net.TCPAddr).Port

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	script := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const unrelated = net.Open('tcp', '127.0.0.2:%d');
  unrelated.Close();
  const own = net.Open('tcp', 'localhost:%d');
  own.Close();
  return { success: true, response: "ok" };
}
run();`, otherPort, targetPort)
	request := &javascript.Request{Code: script}
	require.NoError(t, request.Compile(executorOptions))

	var got output.InternalEvent
	input := fmt.Sprintf("http://localhost:%d/", targetPort)
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input), nil, nil, func(event *output.InternalWrappedEvent) {
		got = event.InternalEvent
	}))
	require.Equal(t, "127.0.0.1", got["ip"], "the event reports the input host's own dialed address")
}

// TestPreConditionReportsItsOwnDial covers a precondition that dials the target
// and then returns false: the failed event it produces reports the address the
// precondition reached instead of an empty ip.
func TestPreConditionReportsItsOwnDial(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the windows runner does not resolve localhost")
	}

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	request := &javascript.Request{
		PreCondition: fmt.Sprintf(`const net = require('nuclei/net');
const conn = net.Open('tcp', 'localhost:%d');
conn.Close();
false;`, port),
		Code: "function run() { return { success: true, response: \"ok\" }; }\nrun();",
	}
	require.NoError(t, request.Compile(executorOptions))

	var got output.InternalEvent
	input := fmt.Sprintf("http://localhost:%d/", port)
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input), nil, nil, func(event *output.InternalWrappedEvent) {
		got = event.InternalEvent
	}))
	require.NotNil(t, got, "the failed precondition still produces an event")
	require.Equal(t, "127.0.0.1", got["ip"], "the failed event reports the address the precondition dialed")
}
