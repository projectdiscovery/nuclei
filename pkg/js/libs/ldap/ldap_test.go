package ldap

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestNewClientDeniesRestrictedLocalTCPBeforeDial(t *testing.T) {
	_, err := newLDAPClientForTest(t, &types.Options{
		RestrictLocalNetworkAccess: true,
	}, "ldap://127.0.0.1")

	requireNetworkPolicyError(t, err, "127.0.0.1")
	requireRejectedBeforeDial(t, err)
}

func TestNewClientDeniesLDAPIAsLocalNetworkAccess(t *testing.T) {
	_, err := newLDAPClientForTest(t, &types.Options{
		RestrictLocalNetworkAccess: true,
	}, "ldapi:///var/run/slapd/ldapi")

	requireNetworkPolicyError(t, err, "127.0.0.1")
	requireRejectedBeforeDial(t, err)
}

func requireRejectedBeforeDial(t *testing.T, err error) {
	t.Helper()

	if strings.Contains(err.Error(), "failed to connect to ldap server") {
		t.Fatalf("ldap target should be rejected by policy before dialing, got %q", err)
	}
}

func TestNewClientAllowsTCPWhenNetworkPolicyAllows(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = listener.Close()
	}()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
			return
		}
		accepted <- nil
	}()

	client, err := newLDAPClientForTest(t, &types.Options{}, "ldap://"+listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.conn.Close()
	})

	select {
	case conn := <-accepted:
		if conn == nil {
			t.Fatal("listener closed before accepting ldap connection")
		}
		_ = conn.Close()
	case <-time.After(time.Second):
		t.Fatal("ldap constructor did not connect to allowed listener")
	}
}

// A server that accepts and never answers used to keep Authenticate, and the runtime
// abandoned around it, blocked for the life of the process.
func TestAuthenticateReturnsWhenTheContextIsDone(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	go func() {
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
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := newLDAPClientWithContextForTest(t, ctx, &types.Options{}, "ldap://"+listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			_ = recover() // the failed bind is thrown to the runtime
		}()
		client.Authenticate("user", "")
	}()

	select {
	case <-done:
		t.Fatal("Authenticate returned before the server answered or the context was done")
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Authenticate still blocked after the context was done")
	}
}

func TestDecodeSID(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "1 byte",
			input:    "\x01",
			expected: "",
		},
		{
			name:     "2 bytes",
			input:    "\x01\x05",
			expected: "",
		},
		{
			name:     "7 bytes",
			input:    "\x01\x05\x00\x00\x00\x00\x00",
			expected: "",
		},
		{
			name:     "8 bytes with subAuthorityCount=1",
			input:    "\x01\x01\x00\x00\x00\x00\x00\x05",
			expected: "",
		},
		{
			name:     "11 bytes with subAuthorityCount=1 (partial sub-authority)",
			input:    "\x01\x01\x00\x00\x00\x00\x00\x05\x15\x00\x00",
			expected: "",
		},
		{
			name:     "12 bytes with subAuthorityCount=2",
			input:    "\x01\x02\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00",
			expected: "",
		},
		{
			name:     "8 bytes with max subAuthorityCount=255",
			input:    "\x01\xff\x00\x00\x00\x00\x00\x05",
			expected: "",
		},
		{
			name:     "ASCII SID string",
			input:    "S-1-5-21-3623811015-3361044348-30300820-1013",
			expected: "",
		},
		{
			name:     "Valid 8-byte SID with 0 sub-authorities (S-1-5)",
			input:    "\x01\x00\x00\x00\x00\x00\x00\x05",
			expected: "S-1-5",
		},
		{
			name:     "Valid 12-byte SID (S-1-5-21)",
			input:    "\x01\x01\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00",
			expected: "S-1-5-21",
		},
		{
			name:     "Valid multi-sub-authority SID (S-1-5-21-1000-1013)",
			input:    "\x01\x03\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\xe8\x03\x00\x00\xf5\x03\x00\x00",
			expected: "S-1-5-21-1000-1013",
		},
		{
			name:     "Valid SID with trailing bytes (S-1-5-21)",
			input:    "\x01\x01\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\xff",
			expected: "S-1-5-21",
		},
		{
			name:     "Valid domain SID with high-bit 32-bit sub-authorities",
			input:    "\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x47\x1a\x00\xd8\xbc\x0f\x56\xc8\x14\x59\xce\x01\xf5\x03\x00\x00",
			expected: "S-1-5-21-3623885383-3361083324-30300436-1013",
		},
		{
			name:     "Valid SID with 48-bit authority exceeding int32",
			input:    "\x01\x00\x00\x01\x00\x00\x00\x01",
			expected: "S-1-0x000100000001",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DecodeSID(tc.input)
			if got != tc.expected {
				t.Errorf("DecodeSID(%x) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func newLDAPClientForTest(t *testing.T, options *types.Options, ldapURL string) (*Client, error) {
	t.Helper()
	return newLDAPClientWithContextForTest(t, context.Background(), options, ldapURL)
}

func newLDAPClientWithContextForTest(t *testing.T, ctx context.Context, options *types.Options, ldapURL string) (*Client, error) {
	t.Helper()

	executionID := "ldap-" + strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	options.ExecutionId = executionID
	if err := protocolstate.Init(options); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		protocolstate.Close(executionID)
	})

	runtime := goja.New()
	runtime.SetContextValue("executionId", executionID)
	runtime.SetContextValue("ctx", ctx)

	obj, err := runtime.New(runtime.ToValue(NewClient), runtime.ToValue(ldapURL), runtime.ToValue("corp.internal"))
	if err != nil {
		return nil, err
	}

	client, ok := obj.Export().(*Client)
	if !ok {
		t.Fatalf("expected *Client export, got %T", obj.Export())
	}
	return client, nil
}

func requireNetworkPolicyError(t *testing.T, err error, target string) {
	t.Helper()

	if err == nil {
		t.Fatal("expected network-policy denial, got nil")
	}
	if !strings.Contains(err.Error(), "network policy") || !strings.Contains(err.Error(), target) {
		t.Fatalf("expected network-policy denial for %q, got %q", target, err)
	}
}

func TestAuthenticateOptionsPreferHash(t *testing.T) {
	if !authenticationUsesHash(AuthenticateOptions{Username: "user", Hash: "ntlm-hash"}) {
		t.Fatal("expected hash authentication mode")
	}
	if !authenticationUsesHash(AuthenticateOptions{Username: "user", Password: "password", Hash: "ntlm-hash"}) {
		t.Fatal("expected hash to take precedence over password")
	}
	if authenticationUsesHash(AuthenticateOptions{Username: "user", Password: "password"}) {
		t.Fatal("expected password authentication mode")
	}
}

func TestParseLdapEntryDecodesGeneralizedCurrentTime(t *testing.T) {
	entry := goldap.NewEntry("", map[string][]string{
		"currentTime": {"20240501123045.0Z", "20240501143045Z", "20240501123045.0+0200"},
	})

	parsed := parseLdapEntry(entry)
	want := []string{
		"2024-05-01 12:30:45 pm",
		"2024-05-01 2:30:45 pm",
		"2024-05-01 10:30:45 am",
	}
	if len(parsed.Attributes.CurrentTime) != len(want) {
		t.Fatalf("got %d currentTime entries, want %d: %v", len(parsed.Attributes.CurrentTime), len(want), parsed.Attributes.CurrentTime)
	}
	for i := range want {
		if parsed.Attributes.CurrentTime[i] != want[i] {
			t.Errorf("CurrentTime[%d] = %q, want %q", i, parsed.Attributes.CurrentTime[i], want[i])
		}
	}
}
