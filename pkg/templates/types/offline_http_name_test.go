package types

import "testing"

// TestOfflineHTTPProtocolHasAName pins the name of a protocol type a template
// reaches without declaring it: an HTTP block whose only path is the base URL is
// executed as an offline-http request. Without an entry in the name table the
// type was the empty string, so -type offline-http was rejected as unknown and
// the name printed as nothing wherever a type is named.
func TestOfflineHTTPProtocolHasAName(t *testing.T) {
	if got := OfflineHTTPProtocol.String(); got != "offline-http" {
		t.Fatalf("OfflineHTTPProtocol.String() = %q, want %q", got, "offline-http")
	}

	found := false
	for _, name := range SupportedProtocolsStrings() {
		if name == "offline-http" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("SupportedProtocolsStrings() does not list offline-http: %v", SupportedProtocolsStrings())
	}

	var parsed ProtocolTypes
	if err := parsed.Set("offline-http"); err != nil {
		t.Fatalf("the accepted type list does not accept offline-http: %v", err)
	}
	if len(parsed) != 1 || parsed[0] != OfflineHTTPProtocol {
		t.Fatalf("-type offline-http resolved to %v, want %v", parsed, []ProtocolType{OfflineHTTPProtocol})
	}
}
