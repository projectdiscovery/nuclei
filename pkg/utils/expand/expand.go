package expand

import (
	"fmt"
	"net"

	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/mapcidr/asn"
)

// ASNResolver resolves an ASN to the ranges it announces. The default one asks
// the API; a caller that needs the lookup to be answered differently, such as a
// test that makes it fail, supplies its own.
type ASNResolver func(value string) ([]*net.IPNet, error)

// DefaultASNResolver is the API lookup of an ASN's ranges.
func DefaultASNResolver(value string) ([]*net.IPNet, error) {
	return asn.GetCIDRsForASNNum(value)
}

// CIDR expands a CIDR to its IPs. A range that cannot be expanded is an error:
// returning an empty list instead would drop the target without a word.
func CIDR(value string) ([]string, error) {
	var ips []string
	ipsCh, err := mapcidr.IPAddressesAsStream(value)
	if err != nil {
		return nil, err
	}
	for ip := range ipsCh {
		ips = append(ips, ip)
	}
	return ips, nil
}

// LookupError is returned when the resolver itself failed, as opposed to an ASN
// that resolved to no range or a range that could not be expanded. A caller can
// tell an unavailable service from a defect in its own input.
type LookupError struct {
	Err error
}

func (e *LookupError) Error() string { return e.Err.Error() }

func (e *LookupError) Unwrap() error { return e.Err }

// ASN expands an ASN to its IPs. A lookup that fails, and an ASN that resolves
// to no range at all, are errors: either one would otherwise scan nothing and
// report success. A nil resolver uses DefaultASNResolver.
func ASN(value string, resolve ASNResolver) ([]string, error) {
	if resolve == nil {
		resolve = DefaultASNResolver
	}
	cidrs, err := resolve(value)
	if err != nil {
		return nil, &LookupError{Err: err}
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("%s resolved to no range", value)
	}
	var ips []string
	for _, cidr := range cidrs {
		expanded, err := CIDR(cidr.String())
		if err != nil {
			return nil, err
		}
		ips = append(ips, expanded...)
	}
	return ips, nil
}
