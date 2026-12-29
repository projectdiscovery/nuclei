package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// TestTypeFilterKeepsOfflineHTTPUnderHTTP pins that naming the type does not
// change what a type filter runs: an offline-http template is an http block
// whose only path is the base URL, so -type http keeps it, and -et http drops
// it. Before the type had a name it passed every inclusion filter by accident of
// the empty string, which also meant -type dns kept it.
func TestTypeFilterKeepsOfflineHTTPUnderHTTP(t *testing.T) {
	http := &TagFilter{types: map[types.ProtocolType]struct{}{types.HTTPProtocol: {}}}
	if !isTemplateTypeMatch(http, types.OfflineHTTPProtocol) {
		t.Fatal("-type http dropped an offline-http template")
	}

	dns := &TagFilter{types: map[types.ProtocolType]struct{}{types.DNSProtocol: {}}}
	if isTemplateTypeMatch(dns, types.OfflineHTTPProtocol) {
		t.Fatal("-type dns kept an offline-http template")
	}

	excludeHTTP := &TagFilter{excludeTypes: map[types.ProtocolType]struct{}{types.HTTPProtocol: {}}}
	if isTemplateTypeMatch(excludeHTTP, types.OfflineHTTPProtocol) {
		t.Fatal("-et http kept an offline-http template")
	}

	offline := &TagFilter{types: map[types.ProtocolType]struct{}{types.OfflineHTTPProtocol: {}}}
	if !isTemplateTypeMatch(offline, types.OfflineHTTPProtocol) {
		t.Fatal("-type offline-http dropped an offline-http template")
	}
}
