package dns

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
)

// startDNSServer answers every query with a TXT record, or with the A records
// in addrs when the question is for name, and counts the queries.
func startDNSServer(t *testing.T, name string, addrs []string, hits *atomic.Int32) (address string, tcp bool) {
	t.Helper()
	// Windows can refuse TCP on the port of a fresh UDP socket, so try
	// another port when that happens.
	pc, l, tcpErr := listenUDPAndTCP(t)
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == name && question.Qtype == dns.TypeA:
			for _, addr := range addrs {
				rr, _ := dns.NewRR(name + " 0 IN A " + addr)
				m.Answer = append(m.Answer, rr)
			}
		case question.Name == name:
		default:
			rr, _ := dns.NewRR(question.Name + ` 0 IN TXT "answer"`)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	if l != nil {
		tcpServer := &dns.Server{Listener: l, Handler: server.Handler}
		go func() { _ = tcpServer.ActivateAndServe() }()
		t.Cleanup(func() { _ = tcpServer.Shutdown() })
	} else {
		// the queries of the tests that use this server go over UDP; only a
		// resolver named with a tcp: prefix needs the listener, and that subtest
		// skips itself when the runner refuses the port
		t.Logf("no TCP listener for %s on this runner: %v", pc.LocalAddr(), tcpErr)
	}
	return pc.LocalAddr().String(), l != nil
}

// listenUDPAndTCP binds UDP and TCP on the same port. The TCP twin of a free
// UDP port can be taken, or reserved on Windows, so it tries a few ports. When
// every try fails, it returns a UDP socket alone, a nil listener, and the last
// TCP error.
func listenUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener, error) {
	t.Helper()
	var tcpErr error
	for range 10 {
		// The TCP port is picked first. A Windows excluded port range keeps
		// TCP off a span of ports but not UDP, so a UDP port chosen first can
		// land in one and its TCP twin is then refused.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tcpErr = err
			continue
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err == nil {
			return pc, l, nil
		}
		_ = l.Close()
		tcpErr = err
	}
	// the UDP half is what the queries of these tests use, so it is kept even
	// when the runner refuses the TCP twin
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return pc, nil, tcpErr
}

// useSystemResolver sends the lookups of the process to the DNS server at address.
func useSystemResolver(t *testing.T, address string) {
	t.Helper()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", address)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = previous })
}

func TestDNSResolverNameObeysNetworkPolicy(t *testing.T) {
	// The resolver name has an allowed address and a denied address. The
	// policy check passes because one address is allowed, so the query must
	// not go to the denied one.
	var deniedHits, systemHits atomic.Int32
	denied, deniedTCP := startDNSServer(t, "", nil, &deniedHits)
	_, port, err := net.SplitHostPort(denied)
	require.NoError(t, err)
	system, _ := startDNSServer(t, "resolver.nuclei-test.", []string{"127.0.0.1", "127.0.0.2"}, &systemHits)
	useSystemResolver(t, system)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.ExcludeTargets = []string{"127.0.0.1"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-resolver-policy",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})

	for _, resolver := range []string{"resolver.nuclei-test:" + port, "tcp:resolver.nuclei-test:" + port} {
		t.Run(resolver, func(t *testing.T) {
			if strings.HasPrefix(resolver, "tcp:") && !deniedTCP {
				t.Skip("this runner refused a TCP listener on the test server's port")
			}
			deniedHits.Store(0)
			request := &Request{
				RequestType: DNSRequestTypeHolder{DNSRequestType: TXT},
				Class:       "INET",
				Retries:     2,
				Name:        "{{FQDN}}",
				Resolvers:   []string{resolver},
			}
			require.NoError(t, request.Compile(executerOpts))

			msg := new(dns.Msg)
			msg.SetQuestion("example.com.", dns.TypeTXT)
			_, _ = request.dnsClient.Do(msg)
			require.Zero(t, deniedHits.Load(), "dns query reached a denied address")
		})
	}
}

func TestDNSResolverNameLookupStopsAtTimeout(t *testing.T) {
	// The system resolver never answers, so the lookup that pins the resolver
	// name must stop at the timeout.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	useSystemResolver(t, silent.LocalAddr().String())

	start := time.Now()
	_, err = pinResolverHost(t.Name(), "silent.nuclei-test:53", "silent.nuclei-test", time.Second)
	require.Error(t, err)
	require.Less(t, time.Since(start), 4*time.Second, "the resolver lookup did not stop at the timeout")
}
