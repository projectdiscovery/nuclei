package dns

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestDNSTraceCanonicalizesCNAMEKeys(t *testing.T) {
	var rounds atomic.Int32
	server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		if question.Qtype == dns.TypeA {
			rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
			return
		}
		round := int(rounds.Add(1))
		target := "loop.nuclei-test."
		if round%2 == 0 {
			target = "LOOP.NUCLEI-TEST."
		}
		cname, _ := dns.NewRR(fmt.Sprintf("%s 0 IN CNAME %s", question.Name, target))
		m.Answer = append(m.Answer, cname)
		ns, _ := dns.NewRR("ns.nuclei-test. 0 IN NS ns.nuclei-test.")
		m.Answer = append(m.Answer, ns)
		_ = w.WriteMsg(m)
	})
	_, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	prevPort := traceNameServerPort
	traceNameServerPort = port
	t.Cleanup(func() { traceNameServerPort = prevPort })
	prevRoots := retryabledns.RootDNSServersIPv4
	retryabledns.RootDNSServersIPv4 = []string{server}
	t.Cleanup(func() { retryabledns.RootDNSServersIPv4 = prevRoots })

	prevMax := retryabledns.DefaultMaxPerCNAMEFollows
	retryabledns.DefaultMaxPerCNAMEFollows = 2
	t.Cleanup(func() { retryabledns.DefaultMaxPerCNAMEFollows = prevMax })

	client, err := retryabledns.New([]string{server}, 1)
	require.NoError(t, err)

	_, err = trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 8)
	require.NoError(t, err)
	// With limit=2, the same target (ignoring case) may be followed twice; the third occurrence breaks.
	require.EqualValues(t, 3, rounds.Load())
}
