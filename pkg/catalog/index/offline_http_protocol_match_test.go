package index

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// TestMatchesProtocolCoversOfflineHTTPUnderHTTP pins that the index filter
// answers like the parse-time one for a named offline-http type: a request for
// http covers it, a request for another type does not, and a request for
// offline-http names it directly.
func TestMatchesProtocolCoversOfflineHTTPUnderHTTP(t *testing.T) {
	metadata := &Metadata{ProtocolType: types.OfflineHTTPProtocol.String()}

	if !metadata.MatchesProtocol(types.HTTPProtocol) {
		t.Fatal("a request for http does not cover an offline-http template")
	}
	if !metadata.MatchesProtocol(types.OfflineHTTPProtocol) {
		t.Fatal("a request for offline-http does not match an offline-http template")
	}
	if metadata.MatchesProtocol(types.DNSProtocol) {
		t.Fatal("a request for dns matched an offline-http template")
	}
}
