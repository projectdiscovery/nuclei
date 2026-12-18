package dns

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/retryabledns"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// traceNameServerPort is the port of the name servers that a trace queries.
var traceNameServerPort = "53"

// maxTraceNameServerLookups bounds the glueless name server names a trace
// resolves through the scan resolvers.
const maxTraceNameServerLookups = 32

// isReferral reports whether a response delegates the name to another zone. A
// referral answers nothing and carries no SOA. A response that answers the
// question ends the trace even when it also lists its zone's name servers, and a
// negative answer lists the SOA of the zone that answered together with those
// name servers, so neither of them sends the trace anywhere.
func isReferral(msg *dns.Msg) bool {
	if msg == nil || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) > 0 {
		return false
	}
	for _, record := range msg.Ns {
		if _, ok := record.(*dns.SOA); ok {
			return false
		}
	}
	return true
}

// referralNameServers returns the name servers of a delegation. A root or
// parent server answers with a referral that lists the name servers of the
// next zone in the authority section, and retryabledns parses only the answer
// section, so DNSData.NS is empty for it.
func referralNameServers(msg *dns.Msg) []string {
	if msg == nil {
		return nil
	}
	var names []string
	for _, record := range msg.Ns {
		if ns, ok := record.(*dns.NS); ok {
			names = append(names, strings.TrimSuffix(ns.Ns, "."))
		}
	}
	return names
}

// referralGlue returns the addresses of the name servers of a referral from its
// additional section, keyed by name server name. A referral usually carries
// them, so the trace does not have to resolve every name server of the next zone
// through the scan resolvers.
func referralGlue(msg *dns.Msg) map[string][]string {
	if msg == nil {
		return nil
	}
	glue := make(map[string][]string)
	for _, record := range msg.Extra {
		if a, ok := record.(*dns.A); ok {
			glue[dns.CanonicalName(a.Hdr.Name)] = append(glue[dns.CanonicalName(a.Hdr.Name)], a.A.String())
		}
	}
	return glue
}

// traceContextErr returns the context's error once it is done or its deadline
// has passed. The socket deadline of a trace lookup is the context deadline, so
// a read can time out a moment before the context reports itself done.
func traceContextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// traceCallWithContext runs a call that takes no context and returns early
// when the context is done. The call's own timeout bounds the goroutine.
func traceCallWithContext[T any](ctx context.Context, call func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, err := call()
		done <- result{value: value, err: err}
	}()
	select {
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case res := <-done:
		return res.value, res.err
	}
}

// trace follows the delegation of host from the root servers in the same way
// as retryabledns.Client.Trace, but it skips name server addresses that the
// network policy denies. The name servers come from the responses, so the owner
// of a zone could otherwise send the queries of a trace to internal addresses.
func trace(ctx context.Context, executionID string, client *dnsclientpool.Client, host string, requestType uint16, maxRecursion int) (*retryabledns.TraceData, error) {
	var traceData retryabledns.TraceData
	host = dns.CanonicalName(host)
	servers := retryabledns.RootDNSServersIPv4
	seenNS := make(map[string]struct{})
	seenCName := make(map[string]int)
	resolvedNS := make(map[string][]string)
	nsLookups := 0
	// every round is one query to the root servers, so a depth of N runs N
	// rounds; the depth the request sets is the number of queries
	for range maxRecursion {
		if err := traceContextErr(ctx); err != nil {
			return nil, err
		}
		responses, err := traceCallWithContext(ctx, func() ([]*retryabledns.DNSData, error) {
			return client.QueryParallel(host, requestType, servers)
		})
		if err != nil {
			return nil, err
		}
		for _, server := range servers {
			seenNS[server] = struct{}{}
		}
		if len(responses) == 0 {
			return &traceData, nil
		}
		for _, dnsData := range responses {
			if dnsData != nil && len(dnsData.Resolver) > 0 {
				traceData.DNSData = append(traceData.DNSData, dnsData)
			}
		}

		var nameServers []string
		var nextCname string
		var nsNames []string
		glue := make(map[string][]string)
		for _, dnsData := range responses {
			if dnsData == nil {
				continue
			}
			nsNames = append(nsNames, dnsData.NS...)
			if isReferral(dnsData.RawResp) {
				nsNames = append(nsNames, referralNameServers(dnsData.RawResp)...)
				for name, addresses := range referralGlue(dnsData.RawResp) {
					glue[name] = append(glue[name], addresses...)
				}
			}
			if nextCname == "" && len(dnsData.CNAME) > 0 {
				nextCname = dnsData.CNAME[0]
			}
		}
		for _, ns := range sliceutil.Dedupe(nsNames) {
			if err := traceContextErr(ctx); err != nil {
				return nil, err
			}
			key := dns.CanonicalName(ns)
			addresses := glue[key]
			if len(addresses) == 0 {
				if cached, ok := resolvedNS[key]; ok {
					addresses = cached
				} else {
					if nsLookups >= maxTraceNameServerLookups {
						continue
					}
					nsLookups++
					// resolve through the scan resolvers (-r), not the system resolver
					nsData, err := client.QueryMultipleContext(ctx, ns, []uint16{dns.TypeA})
					if err != nil {
						if ctxErr := traceContextErr(ctx); ctxErr != nil {
							return nil, ctxErr
						}
						if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
							return nil, err
						}
						resolvedNS[key] = nil
						continue
					}
					if nsData != nil {
						addresses = nsData.A
					}
					resolvedNS[key] = addresses
				}
			}
			for _, ip := range addresses {
				if !protocolstate.IsHostAllowed(executionID, ip) {
					continue
				}
				nameServers = append(nameServers, net.JoinHostPort(ip, traceNameServerPort))
			}
		}
		nameServers = sliceutil.Dedupe(nameServers)
		if len(nameServers) == 0 {
			break
		}

		server := nameServers[rand.Intn(len(nameServers))] // #nosec G404
		if _, ok := seenNS[server]; ok && nextCname == "" {
			break
		}
		servers = []string{server}

		if nextCname != "" {
			seenCName[nextCname]++
			if seenCName[nextCname] > retryabledns.DefaultMaxPerCNAMEFollows {
				break
			}
			host = nextCname
		}
	}
	if err := traceContextErr(ctx); err != nil {
		return nil, err
	}
	return &traceData, nil
}
