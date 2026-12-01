package dns

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestRRToStringSeparatesRecords(t *testing.T) {
	records := []dns.RR{
		&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET}, Mx: "mx1.example.com.", Preference: 10},
		&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET}, Mx: "mx2.example.com.", Preference: 20},
	}

	got := rrToString(records)
	if strings.Count(got, "\tIN\tMX\t") != 2 {
		t.Fatalf("expected 2 MX records, got %q", got)
	}
	if !strings.Contains(got, "\n") {
		t.Errorf("records are concatenated without a separator: %q", got)
	}
	if !strings.Contains(got, "10 mx1.example.com.") || !strings.Contains(got, "20 mx2.example.com.") {
		t.Errorf("missing individual MX records: %q", got)
	}
}
