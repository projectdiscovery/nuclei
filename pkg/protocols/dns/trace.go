package dns

import (
	"context"
	"math/rand"
	"net"
	"strings"

	"github.com/miekg/dns"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/retryabledns"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// traceNameServerPort is the port of the name servers that a trace queries.
var traceNameServerPort = "53"

// traceReferralNameServers returns the name servers from a response, including
// the ones in the authority section of a referral that retryabledns leaves out
// of DNSData.NS.
func traceReferralNameServers(dnsData *retryabledns.DNSData) []string {
	names := append([]string(nil), dnsData.NS...)
	if dnsData.RawResp != nil {
		for _, rr := range dnsData.RawResp.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				names = append(names, strings.TrimSuffix(ns.Ns, "."))
			}
		}
	}
	return sliceutil.Dedupe(names)
}

// trace follows the delegation of host from the root servers in the same way
// as retryabledns.Client.Trace, but it skips name server addresses that the
// network policy denies. The name servers come from the answers, so the owner
// of a zone could otherwise send the queries of a trace to internal addresses.
func trace(ctx context.Context, executionID string, client *dnsclientpool.Client, host string, requestType uint16, maxRecursion int) (*retryabledns.TraceData, error) {
	var traceData retryabledns.TraceData
	host = dns.CanonicalName(host)
	servers := retryabledns.RootDNSServersIPv4
	seenNS := make(map[string]struct{})
	seenCName := make(map[string]int)
	// every round is one query to the root servers, so a depth of N runs N
	// rounds; the depth the request sets is the number of queries
	for range maxRecursion {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		responses, err := client.QueryParallel(host, requestType, servers)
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

		// Every server of a zone answers with the same delegation, so the same
		// name server arrives once per response. Collect the names first and look
		// each one up once: a referral repeated by N servers otherwise costs N*N
		// lookups through the scan resolvers.
		var referralNames []string
		var nextCname string
		for _, dnsData := range responses {
			if dnsData == nil {
				continue
			}
			referralNames = append(referralNames, traceReferralNameServers(dnsData)...)
			if nextCname == "" && len(dnsData.CNAME) > 0 {
				nextCname = dnsData.CNAME[0]
			}
		}

		var nameServers []string
		for _, ns := range sliceutil.Dedupe(referralNames) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// resolve through the scan resolvers (-r), not the system resolver
			nsData, err := client.A(ns)
			if err != nil || nsData == nil {
				continue
			}
			for _, ip := range nsData.A {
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
	return &traceData, nil
}
