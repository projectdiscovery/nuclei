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
		// The exclusion is a lower case regex and the answer carries upper case,
		// so only the canonical form can match.
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "EXCLUDED.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{`^excluded\.example$`},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("an exclusion anchored to the trailing dot matches", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "EXCLUDED.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{`^excluded\.example\.$`},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("soa mailbox with an xn-- local part is allowed", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.SOA{
				Hdr:     dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:      "allowed.example.",
				Mbox:    "xn--ab-.allowed.example.",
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

		result, err := evalNetworkTest(t, `resolve("fixture.example", "soa")`, options)
		require.NoError(t, err)
		require.Equal(t, "allowed.example", result)
	})

	t.Run("soa mailbox with an escaped dot local part is not a subdomain", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.SOA{
				Hdr:     dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:      "allowed.example.",
				Mbox:    `first\.admin.example.com.`,
				Serial:  1,
				Refresh: 3600,
				Retry:   600,
				Expire:  86400,
				Minttl:  60,
			}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"admin.example.com"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "soa")`, options)
		require.NoError(t, err)
		require.Equal(t, "allowed.example", result)
	})

	t.Run("cname answer with an invalid idna label is allowed", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "xn--ab-.allowed.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.NoError(t, err)
		require.Equal(t, "xn--ab-.allowed.example", result)
	})

	t.Run("invalid idna label is not denied by its partial unicode form", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "xn--ab-.allowed.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"ab.allowed.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "cname")`, options)
		require.NoError(t, err)
		require.Equal(t, "xn--ab-.allowed.example", result)
	})

	t.Run("mx answer with an xn-- label that is not punycode is allowed", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.MX{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60}, Preference: 10, Mx: "xn--abc1.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "mx")`, options)
		require.NoError(t, err)
		require.Equal(t, "xn--abc1.example", result)
	})

	for _, exclude := range []string{"bücher.example", "xn--bcher-kva.example"} {
		t.Run("soa mailbox fallback keeps decoded idn labels for "+exclude, func(t *testing.T) {
			resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
				return []dns.RR{&dns.SOA{
					Hdr:     dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
					Ns:      "allowed.example.",
					Mbox:    "xn--ab-.bücher.example.",
					Serial:  1,
					Refresh: 3600,
					Retry:   600,
					Expire:  86400,
					Minttl:  60,
				}}
			})
			options := networkTestOptions(t, &types.Options{
				ExcludeTargets:        []string{exclude},
				InternalResolversList: []string{resolver},
			})

			_, err := evalNetworkTest(t, `resolve("fixture.example", "soa")`, options)
			require.ErrorContains(t, err, "denied by network policy")
		})
	}

	for _, exclude := range []string{"bücher.example", "xn--bcher-kva.example", `^bücher\.example$`} {
		t.Run("utf8 answer name denied by "+exclude, func(t *testing.T) {
			resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
				return []dns.RR{&dns.MX{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60}, Preference: 10, Mx: "bücher.example."}}
			})
			options := networkTestOptions(t, &types.Options{
				ExcludeTargets:        []string{exclude},
				InternalResolversList: []string{resolver},
			})

			_, err := evalNetworkTest(t, `resolve("fixture.example", "mx")`, options)
			require.ErrorContains(t, err, "denied by network policy")
		})
	}

	t.Run("idna answer name denied by unicode regex exclusion", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.MX{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60}, Preference: 10, Mx: "xn--bcher-kva.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{`(?i)^bücher\.example$`},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "mx")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("caa issuer denied by name", func(t *testing.T) {
		for _, tag := range []string{"issue", "issuewild", "issuemail"} {
			t.Run(tag, func(t *testing.T) {
				resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
					return []dns.RR{&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: tag, Value: "excluded.example"}}
				})
				options := networkTestOptions(t, &types.Options{
					ExcludeTargets:        []string{"excluded.example"},
					InternalResolversList: []string{resolver},
				})

				_, err := evalNetworkTest(t, `resolve("fixture.example", "caa")`, options)
				require.ErrorContains(t, err, "denied by network policy")
			})
		}
	})

	t.Run("caa issuer parameters are stripped and every record is checked", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{
				&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "issue", Value: "allowed.example; validationmethods=dns-01"},
				&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "issuemail", Value: "excluded.example; validationmethods=dns-01"},
			}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		_, err := evalNetworkTest(t, `resolve("fixture.example", "caa")`, options)
		require.ErrorContains(t, err, "denied by network policy")
	})

	t.Run("caa issuer with repeated trailing dots is denied", func(t *testing.T) {
		for _, item := range []struct {
			name       string
			value      string
			exclude    string
			restricted bool
		}{
			{name: "excluded host", value: "excluded.example...", exclude: `^excluded\.example$`},
			{name: "local address under lna", value: "127.0.0.1...", restricted: true},
		} {
			t.Run(item.name, func(t *testing.T) {
				resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
					return []dns.RR{&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "issue", Value: item.value}}
				})
				opts := &types.Options{
					RestrictLocalNetworkAccess: item.restricted,
					InternalResolversList:      []string{resolver},
				}
				if item.exclude != "" {
					opts.ExcludeTargets = []string{item.exclude}
				}
				options := networkTestOptions(t, opts)

				_, err := evalNetworkTest(t, `resolve("fixture.example", "caa")`, options)
				require.ErrorContains(t, err, "denied by network policy")
			})
		}
	})

	t.Run("allowed caa issuer and txt text are returned", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			switch question.Qtype {
			case dns.TypeCAA:
				return []dns.RR{&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "issue", Value: "allowed.example"}}
			default:
				return []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"excluded.example"}}}
			}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "caa")`, options)
		require.NoError(t, err)
		require.Equal(t, "allowed.example", result)

		result, err = evalNetworkTest(t, `resolve("fixture.example", "txt")`, options)
		require.NoError(t, err)
		require.Equal(t, "excluded.example", result)
	})

	t.Run("non-issuer caa value is not checked as a host", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "iodef", Value: "excluded.example"}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example", "caa")`, options)
		require.NoError(t, err)
		require.Equal(t, "excluded.example", result)
	})

	t.Run("cname target denied on a and aaaa answers", func(t *testing.T) {
		for _, item := range []struct {
			name  string
			query string
			rr    dns.RR
		}{
			{name: "a", query: "4", rr: &dns.A{Hdr: dns.RR_Header{Name: "excluded.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")}},
			{name: "aaaa", query: "6", rr: &dns.AAAA{Hdr: dns.RR_Header{Name: "excluded.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:4860:4860::8888")}},
		} {
			t.Run(item.name, func(t *testing.T) {
				resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
					return []dns.RR{
						&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "excluded.example."},
						item.rr,
					}
				})
				options := networkTestOptions(t, &types.Options{
					ExcludeTargets:        []string{"excluded.example"},
					InternalResolversList: []string{resolver},
				})

				_, err := evalNetworkTest(t, fmt.Sprintf("resolve(%q, %q)", "fixture.example", item.query), options)
				require.ErrorContains(t, err, "denied by network policy")
			})
		}
	})

	t.Run("allowed cname target on an a answer returns the address", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "allowed.example."},
				&dns.A{Hdr: dns.RR_Header{Name: "allowed.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")},
			}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{"excluded.example"},
			InternalResolversList: []string{resolver},
		})

		result, err := evalNetworkTest(t, `resolve("fixture.example")`, options)
		require.NoError(t, err)
		require.Equal(t, "8.8.8.8", result)
	})

	t.Run("a label that does not decode does not hide the unicode form of the rest", func(t *testing.T) {
		resolver, _ := networkTestAnswers(t, func(question dns.Question) []dns.RR {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "xn--ab-.xn--bcher-kva.example."}}
		})
		options := networkTestOptions(t, &types.Options{
			ExcludeTargets:        []string{`(?i)bücher\.example$`},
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

// A DNS answer can present a label byte that is not valid UTF-8. IDNA cannot
// convert such a byte, so it has to stay in its escaped presentation instead of
// becoming a raw byte that makes the conversion fail on an answer that used to
// pass the policy.
func TestCanonicalNetworkHostKeepsInvalidUTF8Escaped(t *testing.T) {
	host, err := canonicalNetworkHost(`foo\255.example.`)
	require.NoError(t, err, "an escaped non-UTF-8 label must not fail normalization")
	require.Equal(t, `foo\255.example`, host)

	// A run that does form UTF-8 is still decoded, so a name a resolver presents
	// as escaped UTF-8 keeps converting to its IDNA form.
	host, err = canonicalNetworkHost(`caf\195\169.example.`)
	require.NoError(t, err)
	require.Equal(t, "xn--caf-dma.example", host)

	// A backslash that is itself escaped is not the start of a byte escape: the
	// label holds a literal backslash, and the digits after it are text.
	host, err = canonicalNetworkHost(`foo\\195.example.`)
	require.NoError(t, err)
	require.Equal(t, `foo\\195.example`, host)

	// A doubled backslash in front of a single-backslash run: without the pair
	// handling the second backslash starts the run, the two bytes decode as one
	// UTF-8 character, and the label loses the escapes it was presented with.
	host, err = canonicalNetworkHost(`foo\\195\188.example.`)
	require.NoError(t, err)
	require.Equal(t, `foo\\195\188.example`, host)
}
