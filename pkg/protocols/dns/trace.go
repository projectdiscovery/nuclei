package dns

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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

// traceNameKey normalizes DNS names for case-insensitive map lookups (RFC 4343).
func traceNameKey(name string) string {
	return strings.ToLower(dns.CanonicalName(name))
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
			key := traceNameKey(a.Hdr.Name)
			glue[key] = append(glue[key], a.A.String())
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

// queryTraceServers asks every server for host with the class the request asked
// for, and returns one DNSData per reply.
//
// retryabledns' QueryParallel is its only query that takes the servers to ask,
// and it builds each question with SetQuestion, which fixes the class to IN. A
// trace on a template that asks for another class would therefore describe the
// delegation of the right name with the wrong class. The question is built here
// instead and sent through a client whose only resolver is that server, so a
// trace still asks the servers it was given and nothing else.
func queryTraceServers(ctx context.Context, options *types.Options, host string, requestType, requestClass uint16, servers []string, clients map[string]*retryabledns.Client) ([]*retryabledns.DNSData, error) {
	dnsdatas := make([]*retryabledns.DNSData, 0, len(servers))

	proxy := ""
	if options != nil {
		proxy = options.AliveSocksProxy
	}

	// the clients are taken here, on this goroutine, because the cache of a
	// trace is shared by the servers a round asks at once and a map written from
	// several of them at a time is a map written concurrently.
	queryClients := make([]*retryabledns.Client, len(servers))
	for index, server := range servers {
		client, err := traceClientFor(server, proxy, clients)
		if err != nil {
			continue
		}
		queryClients[index] = client
	}

	var wg sync.WaitGroup
	for index, server := range servers {
		dnsdata := &retryabledns.DNSData{}
		dnsdatas = append(dnsdatas, dnsdata)
		client := queryClients[index]
		if client == nil {
			continue
		}
		wg.Add(1)
		go func(server string, client *retryabledns.Client, dnsdata *retryabledns.DNSData) {
			defer wg.Done()
			if err := traceContextErr(ctx); err != nil {
				return
			}

			msg := &dns.Msg{}
			msg.SetQuestion(dns.CanonicalName(host), requestType)
			msg.Question[0].Qclass = requestClass

			// A reply whose response code is not a success comes back together
			// with ErrRetriesExceeded, and it is still the reply of the server:
			// the trace reports its code, its authority section and its raw
			// response, the way QueryParallel recorded them. Any other error
			// joined to it came from the exchange itself - a datagram that did
			// not unpack leaves a partial message, and a reply to another query
			// carries another ID - so the message is not the server's answer.
			resp, err := client.DoContext(ctx, msg)
			if !traceReplyIsUsable(resp, err) {
				return
			}
			if err := dnsdata.ParseFromMsg(resp); err != nil {
				return
			}
			dnsdata.Host = host
			dnsdata.StatusCode = dns.RcodeToString[resp.Rcode]
			dnsdata.StatusCodeRaw = resp.Rcode
			dnsdata.Timestamp = time.Now()
			dnsdata.Resolver = append(dnsdata.Resolver, server)
			dnsdata.RawResp = resp
			dnsdata.Raw = resp.String()
			dedupeDNSData(dnsdata)
		}(server, client, dnsdata)
	}
	wg.Wait()

	return dnsdatas, nil
}

// traceReplyIsUsable reports whether the message a trace query got back is the
// server's reply rather than what was left of an exchange that failed. The
// client reports a complete reply whose status is not definitive as
// ErrRetriesExceeded on its own; a message that came with any other cause was
// read from a failed exchange and is dropped, since a partial message still
// carries a response code and the name servers that would decide the next round.
func traceReplyIsUsable(resp *dns.Msg, err error) bool {
	if resp == nil || !resp.Response {
		return false
	}
	if err == nil {
		return true
	}
	if !errors.Is(err, retryabledns.ErrRetriesExceeded) {
		return false
	}
	for _, cause := range joinedErrors(err) {
		if !errors.Is(cause, retryabledns.ErrRetriesExceeded) {
			return false
		}
	}
	return true
}

// joinedErrors returns the errors a joined error holds, so each cause can be
// judged on its own.
func joinedErrors(err error) []error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	if single, ok := err.(interface{ Unwrap() error }); ok {
		if inner := single.Unwrap(); inner != nil {
			return []error{inner}
		}
	}
	return nil
}

// traceClientFor returns the client of one trace name server. The clients of a
// trace are kept for that trace only: a trace visits a handful of servers, and
// keeping every name server of every trace would hold a client per address for
// the whole scan.
func traceClientFor(server, proxy string, clients map[string]*retryabledns.Client) (*retryabledns.Client, error) {
	key := server + "|" + proxy
	if client, ok := clients[key]; ok {
		return client, nil
	}
	client, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: []string{server},
		MaxRetries:    1,
		Timeout:       retryabledns.DefaultOptions.Timeout,
		Proxy:         proxy,
	})
	if err != nil {
		return nil, err
	}
	clients[key] = client
	return client, nil
}

// dedupeDNSData removes the repeated records of one reply. retryabledns does
// the same for the replies it builds itself, in a method it does not export.
func dedupeDNSData(dnsdata *retryabledns.DNSData) {
	dnsdata.Resolver = sliceutil.Dedupe(dnsdata.Resolver)
	dnsdata.A = sliceutil.Dedupe(dnsdata.A)
	dnsdata.AAAA = sliceutil.Dedupe(dnsdata.AAAA)
	dnsdata.CNAME = sliceutil.Dedupe(dnsdata.CNAME)
	dnsdata.MX = sliceutil.Dedupe(dnsdata.MX)
	dnsdata.PTR = sliceutil.Dedupe(dnsdata.PTR)
	dnsdata.NS = sliceutil.Dedupe(dnsdata.NS)
	dnsdata.TXT = sliceutil.Dedupe(dnsdata.TXT)
	dnsdata.SRV = sliceutil.Dedupe(dnsdata.SRV)
	dnsdata.SOA = sliceutil.Dedupe(dnsdata.SOA)
	dnsdata.CAA = sliceutil.Dedupe(dnsdata.CAA)
	dnsdata.AllRecords = sliceutil.Dedupe(dnsdata.AllRecords)
}

// trace follows the delegation of host from the root servers in the same way
// as retryabledns.Client.Trace, but it skips name server addresses that the
// network policy denies. The name servers come from the responses, so the owner
// of a zone could otherwise send the queries of a trace to internal addresses.
func trace(ctx context.Context, executionID string, options *types.Options, client *dnsclientpool.Client, host string, requestType, requestClass uint16, maxRecursion int) (*retryabledns.TraceData, error) {
	var traceData retryabledns.TraceData
	host = dns.CanonicalName(host)
	servers := retryabledns.RootDNSServersIPv4
	seenNS := make(map[string]struct{})
	seenCName := make(map[string]int)
	resolvedNS := make(map[string][]string)
	traceClients := make(map[string]*retryabledns.Client)
	nsLookups := 0
	// every round is one query to the root servers, so a depth of N runs N
	// rounds; the depth the request sets is the number of queries
	for range maxRecursion {
		if err := traceContextErr(ctx); err != nil {
			return nil, err
		}
		responses, err := traceCallWithContext(ctx, func() ([]*retryabledns.DNSData, error) {
			return queryTraceServers(ctx, options, host, requestType, requestClass, servers, traceClients)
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
			key := traceNameKey(ns)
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
			cnameKey := traceNameKey(nextCname)
			seenCName[cnameKey]++
			if seenCName[cnameKey] > retryabledns.DefaultMaxPerCNAMEFollows {
				break
			}
			host = dns.CanonicalName(nextCname)
		}
	}
	if err := traceContextErr(ctx); err != nil {
		return nil, err
	}
	return &traceData, nil
}
