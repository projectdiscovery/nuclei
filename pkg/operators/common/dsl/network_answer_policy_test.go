package dsl

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// networkTestAnswers starts a stub resolver that answers every query with the
// records answer returns for that question, and reports the query count.
func networkTestAnswers(t *testing.T, answer func(question dns.Question) []dns.RR) (string, *atomic.Int32) {
	t.Helper()

	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	queries := new(atomic.Int32)
	server := &dns.Server{PacketConn: listener, Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		queries.Add(1)
		response := new(dns.Msg).SetReply(request)
		for _, question := range request.Question {
			response.Answer = append(response.Answer, answer(question)...)
		}
		_ = writer.WriteMsg(response)
	})}

	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown())
		require.NoError(t, <-done)
	})

	return listener.LocalAddr().String(), queries
}

// TestResolveAnswerHostPolicy covers the host names a DNS answer carries. The
// network policy already applies to the addresses of an A or AAAA answer; a
// CNAME target, a nameserver, an MX exchange, an SRV target, a PTR name and an
// SOA's nameserver and mailbox name hosts the scan would resolve or dial next, so
// an excluded host must not be handed back to the template either.
func TestResolveAnswerHostPolicy(t *testing.T) {
	type answerSet struct {
		name  string
		query string // the resolve() format argument
		rr    func(question dns.Question, target string) dns.RR
	}

	sets := []answerSet{
		{
			name:  "cname",
			query: "cname",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target}
			},
		},
		{
			name:  "ns",
			query: "ns",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.NS{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: target}
			},
		},
		{
			name:  "mx",
			query: "mx",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.MX{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60}, Preference: 10, Mx: target}
			},
		},
		{
			name:  "srv",
			query: "srv",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.SRV{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 60}, Priority: 0, Weight: 5, Port: 5060, Target: target}
			},
		},
		{
			name:  "ptr",
			query: "ptr",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.PTR{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: target}
			},
		},
		{
			name:  "soa",
			query: "soa",
			rr: func(question dns.Question, target string) dns.RR {
				return &dns.SOA{
					Hdr:     dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
					Ns:      target,
					Mbox:    "hostmaster.example.",
					Serial:  1,
					Refresh: 3600,
					Retry:   600,
					Expire:  86400,
					Minttl:  60,
				}
			},
		},
	}

	for _, set := range sets {
		set := set
		// The allowed record comes first, so a check that only looks at the value
		// resolve returns, or one that skips a record's own names, stays green.
		t.Run(set.name+" answer denied by name after an allowed one", func(t *testing.T) {
			resolver, queries := networkTestAnswers(t, func(question dns.Question) []dns.RR {
				return []dns.RR{set.rr(question, "allowed.example."), set.rr(question, "excluded.example.")}
			})
			options := networkTestOptions(t, &types.Options{
				ExcludeTargets:        []string{"excluded.example"},
				InternalResolversList: []string{resolver},
			})

			_, err := evalNetworkTest(t, fmt.Sprintf("resolve(%q, %q)", "fixture.example", set.query), options)
			require.ErrorContains(t, err, "denied by network policy")
			require.Positive(t, queries.Load())
		})

		t.Run(set.name+" answer allowed", func(t *testing.T) {
			resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
				return []dns.RR{set.rr(question, "allowed.example.")}
			})
			options := networkTestOptions(t, &types.Options{
				ExcludeTargets:        []string{"excluded.example"},
				InternalResolversList: []string{resolver},
			})

			result, err := evalNetworkTest(t, fmt.Sprintf("resolve(%q, %q)", "fixture.example", set.query), options)
			require.NoError(t, err)
			require.Equal(t, "allowed.example", result)
		})
	}

	// An SOA carries two host names, so the mailbox needs its own denied case:
	// the fixture above fixes it to hostmaster.example., which is allowed.
	t.Run("soa mailbox denied by name", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.SOA{
				Hdr:     dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:      "allowed.example.",
				Mbox:    "excluded.example.",
				Serial:  1,
				Refresh: 3600,
				Retry:   600,
				Expire:  86400,
				Minttl:  60,
			}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "soa")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("the exclusion is matched in its canonical form", func(t *testing.T) {
		// The rule is written with upper case and a trailing dot; the answer is
		// plain lower case, and the two still have to meet.
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "excluded.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"EXCLUDED.example."},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("an address exclusion does not reject a name answer", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "allowed.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"8.8.8.0/24"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.NoError(t, err)
		require.Equal(t, "allowed.example", result)
	})
}
