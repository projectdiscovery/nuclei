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
	for i := 1; i < maxRecursion; i++ {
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

		var nameServers []string
		var nextCname string
		var nsNames []string
		for _, dnsData := range responses {
			if dnsData == nil {
				continue
			}
			nsNames = append(nsNames, dnsData.NS...)
			// A response that answers the question ends the trace. An
			// authoritative server that also lists its zone's name servers in the
			// authority section would otherwise count as a referral, and the trace
			// would ask another server of the same zone for a name it already has.
			if dnsData.RawResp != nil && len(dnsData.RawResp.Answer) == 0 {
				nsNames = append(nsNames, referralNameServers(dnsData.RawResp)...)
			}
			if nextCname == "" && len(dnsData.CNAME) > 0 {
				nextCname = dnsData.CNAME[0]
			}
		}
		for _, ns := range sliceutil.Dedupe(nsNames) {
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
