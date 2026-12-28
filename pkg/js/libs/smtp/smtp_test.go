package smtp

import (
	"context"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

type receivedMail struct {
	from string
	to   []string
	data string
}

func TestSendMailDeliversTheMessage(t *testing.T) {
	listener := listenForTest(t)
	received := serveOneSMTPSession(listener)
	client := newSMTPClientForTest(t, context.Background(), listener.Addr().String())

	msg, err := (&SMTPMessage{}).From("scanner@example.com").To("admin@example.org").Subject("hello").Body(goja.New().ToValue("world"))
	if err != nil {
		t.Fatalf("Body() = %v", err)
	}
	sent, err := client.SendMail(msg)
	if err != nil || !sent {
		t.Fatalf("SendMail() = %v, %v; want true, nil", sent, err)
	}

	select {
	case mail := <-received:
		if !strings.Contains(mail.from, "<scanner@example.com>") {
			t.Errorf("MAIL command = %q, want the sender", mail.from)
		}
		if len(mail.to) != 1 || !strings.Contains(mail.to[0], "<admin@example.org>") {
			t.Errorf("RCPT commands = %q, want the one recipient", mail.to)
		}
		if !strings.Contains(mail.data, "Subject: hello") || !strings.Contains(mail.data, "world") {
			t.Errorf("DATA = %q, want the subject and body", mail.data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw the session end")
	}
}

// A server that accepts and never answers used to keep these calls, and the runtime
// abandoned around them, blocked for the life of the process.
func TestCallsReturnWhenTheContextIsDone(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client, *SMTPMessage)
	}{
		{"SendMail", func(c *Client, m *SMTPMessage) { _, _ = c.SendMail(m) }},
		{"IsOpenRelay", func(c *Client, m *SMTPMessage) { _, _ = c.IsOpenRelay(m) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listener := listenForTest(t)
			go holdConnections(listener)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := newSMTPClientForTest(t, ctx, listener.Addr().String())
			msg := (&SMTPMessage{}).From("scanner@example.com").To("admin@example.org")

			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() {
					_ = recover() // SendMail throws its error to the runtime
				}()
				tt.call(client, msg)
			}()

			select {
			case <-done:
				t.Fatal("returned before the server answered or the context was done")
			case <-time.After(200 * time.Millisecond):
			}

			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("still blocked after the context was done")
			}
		})
	}
}

func newSMTPClientForTest(t *testing.T, ctx context.Context, addr string) *Client {
	t.Helper()

	executionID := "smtp-" + strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	if err := protocolstate.Init(&types.Options{ExecutionId: executionID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		protocolstate.Close(executionID)
	})

	runtime := goja.New()
	runtime.SetContextValue("executionId", executionID)
	runtime.SetContextValue("ctx", ctx)

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := runtime.New(runtime.ToValue(NewSMTPClient), runtime.ToValue(host), runtime.ToValue(port))
	if err != nil {
		t.Fatal(err)
	}
	client, ok := obj.Export().(*Client)
	if !ok {
		t.Fatalf("expected *Client export, got %T", obj.Export())
	}
	return client
}

func listenForTest(t *testing.T) net.Listener {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return listener
}

// holdConnections accepts and never answers, like a tarpit.
func holdConnections(listener net.Listener) {
	var held []net.Conn
	for {
		conn, err := listener.Accept()
		if err != nil {
			for _, c := range held {
				_ = c.Close()
			}
			return
		}
		held = append(held, conn)
	}
}

// serveOneSMTPSession answers a single session like a minimal MTA with no extensions,
// and reports what it was sent once the client quits.
func serveOneSMTPSession(listener net.Listener) <-chan receivedMail {
	received := make(chan receivedMail, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
		}()

		tp := textproto.NewConn(conn)
		var mail receivedMail
		_ = tp.PrintfLine("220 test ESMTP")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch verb, _, _ := strings.Cut(line, " "); strings.ToUpper(verb) {
			case "EHLO", "HELO":
				_ = tp.PrintfLine("250 test")
			case "MAIL":
				mail.from = line
				_ = tp.PrintfLine("250 ok")
			case "RCPT":
				mail.to = append(mail.to, line)
				_ = tp.PrintfLine("250 ok")
			case "DATA":
				_ = tp.PrintfLine("354 go ahead")
				body, err := tp.ReadDotBytes()
				if err != nil {
					return
				}
				mail.data = string(body)
				_ = tp.PrintfLine("250 queued")
			case "QUIT":
				_ = tp.PrintfLine("221 bye")
				received <- mail
				return
			default:
				_ = tp.PrintfLine("502 not implemented")
			}
		}
	}()
	return received
}

func TestBodyAcceptsBytes(t *testing.T) {
	rt := goja.New()
	for code, want := range map[string]string{
		`'hello'`:                    "hello",
		`new Uint8Array([104, 105])`: "hi",
		`[0xff, 0x41]`:               "\xffA",
	} {
		v, err := rt.RunString(code)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := (&SMTPMessage{}).Body(v)
		if err != nil || string(msg.msg) != want {
			t.Fatalf("Body(%s) = %q, %v; want %q", code, msg.msg, err, want)
		}
	}
	v, _ := rt.RunString(`[256]`)
	if _, err := (&SMTPMessage{}).Body(v); err == nil || !strings.Contains(err.Error(), "out of byte range") {
		t.Fatalf("Body([256]) error = %v; want out of byte range", err)
	}
}

func TestNewSMTPClientDeniesIPv6LoopbackUnderPolicy(t *testing.T) {
	tests := []struct {
		name string
		opts func(execID string) *types.Options
	}{
		{
			name: "restrict local network access",
			opts: func(execID string) *types.Options {
				return &types.Options{ExecutionId: execID, RestrictLocalNetworkAccess: true}
			},
		},
		{
			name: "exclude targets",
			opts: func(execID string) *types.Options {
				return &types.Options{ExecutionId: execID, ExcludeTargets: []string{"::1"}}
			},
		},
	}

	for _, tt := range tests {
		for _, host := range []string{"::1", "[::1]"} {
			t.Run(tt.name+"/"+host, func(t *testing.T) {
				execID := "smtp-policy-" + strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
				if err := protocolstate.Init(tt.opts(execID)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { protocolstate.Close(execID) })

				runtime := goja.New()
				runtime.SetContextValue("executionId", execID)
				runtime.SetContextValue("ctx", context.Background())

				_, err := runtime.New(runtime.ToValue(NewSMTPClient), runtime.ToValue(host), runtime.ToValue("25"))
				if err == nil {
					t.Fatalf("expected NewSMTPClient(%q, %q) to be denied by network policy, got nil error", host, "25")
				}
				if !strings.Contains(err.Error(), "dropped by network policy") {
					t.Fatalf("unexpected error for NewSMTPClient(%q, %q): %v", host, "25", err)
				}
			})
		}
	}
}

func TestNewSMTPClientDeniesExcludedHostPortEndpoints(t *testing.T) {
	tests := []struct {
		name    string
		exclude string
		host    string
		port    any
	}{
		{"ipv4 host:port", "127.0.0.1:25", "127.0.0.1", "25"},
		{"ipv4 host:port numeric", "127.0.0.1:25", "127.0.0.1", 25},
		{"ipv6 host:port unbracketed", "[::1]:25", "::1", "25"},
		{"ipv6 host:port bracketed", "[::1]:25", "[::1]", 25},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			execID := "smtp-exclude-endpoint-" + strings.NewReplacer("/", "-", " ", "-", ":", "-").Replace(t.Name())
			if err := protocolstate.Init(&types.Options{ExecutionId: execID, ExcludeTargets: []string{tt.exclude}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { protocolstate.Close(execID) })

			runtime := goja.New()
			runtime.SetContextValue("executionId", execID)
			runtime.SetContextValue("ctx", context.Background())

			_, err := runtime.New(runtime.ToValue(NewSMTPClient), runtime.ToValue(tt.host), runtime.ToValue(tt.port))
			if err == nil {
				t.Fatalf("expected NewSMTPClient(%q, %v) to be denied by ExcludeTargets %q", tt.host, tt.port, tt.exclude)
			}
			if !strings.Contains(err.Error(), "dropped by network policy") {
				t.Fatalf("unexpected error for NewSMTPClient(%q, %v): %v", tt.host, tt.port, err)
			}
		})
	}
}

func TestNewSMTPClientAcceptsNumericPortAndBracketedIPv6(t *testing.T) {
	execID := "smtp-ctor-args"
	if err := protocolstate.Init(&types.Options{ExecutionId: execID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { protocolstate.Close(execID) })

	runtime := goja.New()
	runtime.SetContextValue("executionId", execID)
	runtime.SetContextValue("ctx", context.Background())
	if err := runtime.Set("Client", NewSMTPClient); err != nil {
		t.Fatal(err)
	}

	val, err := runtime.RunString(`new Client("127.0.0.1", 25)`)
	if err != nil {
		t.Fatalf("new Client with numeric port failed: %v", err)
	}
	client, ok := val.Export().(*Client)
	if !ok {
		t.Fatalf("expected *Client, got %T", val.Export())
	}
	if client.host != "127.0.0.1" || client.port != "25" {
		t.Fatalf("got host=%q port=%q, want 127.0.0.1:25", client.host, client.port)
	}

	val, err = runtime.RunString(`new Client("[::1]", 2525)`)
	if err != nil {
		t.Fatalf("new Client with bracketed IPv6 and numeric port failed: %v", err)
	}
	client, ok = val.Export().(*Client)
	if !ok {
		t.Fatalf("expected *Client, got %T", val.Export())
	}
	if client.host != "::1" || client.port != "2525" {
		t.Fatalf("got host=%q port=%q, want ::1:2525", client.host, client.port)
	}

	for _, script := range []string{
		`new Client("127.0.0.1", 0)`,
		`new Client("127.0.0.1", 65536)`,
		`new Client("127.0.0.1", 25.5)`,
		`new Client("127.0.0.1", null)`,
		`new Client("127.0.0.1", "")`,
		`new Client("127.0.0.1", "abc")`,
		`new Client("127.0.0.1", {})`,
	} {
		if _, err := runtime.RunString(script); err == nil {
			t.Fatalf("expected %s to fail validation", script)
		}
	}
}
