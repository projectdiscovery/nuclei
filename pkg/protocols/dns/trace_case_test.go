package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestDNSTraceNormalizesCNAMEAndNSKeysCaseInsensitively(t *testing.T) {
	t.Run("cname_loop_limit", func(t *testing.T) {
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
	})

	t.Run("mixed_case_referral_glue", func(t *testing.T) {
		var glueLookups atomic.Int32
		server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			question := q.Question[0]
			if question.Qtype == dns.TypeA {
				if strings.EqualFold(question.Name, "glued.nuclei-test.") {
					glueLookups.Add(1)
				}
				rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
				m.Answer = append(m.Answer, rr)
				_ = w.WriteMsg(m)
				return
			}
			ns, _ := dns.NewRR("trace.nuclei-test. 0 IN NS glued.nuclei-test.")
			m.Ns = append(m.Ns, ns)
			glue, _ := dns.NewRR("GLUED.NUCLEI-TEST. 0 IN A 127.0.0.1")
			m.Extra = append(m.Extra, glue)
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

		client, err := retryabledns.New([]string{server}, 1)
		require.NoError(t, err)

		_, err = trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 2)
		require.NoError(t, err)
		require.EqualValues(t, 0, glueLookups.Load())
		msg := new(dns.Msg)
		glueRR, err := dns.NewRR("GLUED.NUCLEI-TEST. 0 IN A 192.0.2.1")
		require.NoError(t, err)
		msg.Extra = append(msg.Extra, glueRR)
		require.Equal(t, []string{"192.0.2.1"}, referralGlue(msg)["glued.nuclei-test."])
	})

	t.Run("resolved_ns_cache_case", func(t *testing.T) {
		var nsLookups atomic.Int32
		var rounds atomic.Int32
		server := serveTraceDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			question := q.Question[0]
			if question.Qtype == dns.TypeA {
				if strings.EqualFold(question.Name, "cached.nuclei-test.") {
					nsLookups.Add(1)
				}
				rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
				m.Answer = append(m.Answer, rr)
				_ = w.WriteMsg(m)
				return
			}
			round := rounds.Add(1)
			if round == 1 {
				cached, _ := dns.NewRR("cached.nuclei-test. 0 IN NS cached.nuclei-test.")
				m.Answer = append(m.Answer, cached)
				cname, _ := dns.NewRR(question.Name + " 0 IN CNAME next.nuclei-test.")
				m.Answer = append(m.Answer, cname)
			} else {
				cachedUpper, _ := dns.NewRR("CACHED.NUCLEI-TEST. 0 IN NS CACHED.NUCLEI-TEST.")
				m.Answer = append(m.Answer, cachedUpper)
			}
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

		client, err := retryabledns.New([]string{server}, 1)
		require.NoError(t, err)

		_, err = trace(context.Background(), traceExecution(t), &types.Options{}, &dnsclientpool.Client{Client: client}, "trace.nuclei-test", dns.TypeTXT, dns.ClassINET, 3)
		require.NoError(t, err)
		require.EqualValues(t, 1, nsLookups.Load())
	})
}
