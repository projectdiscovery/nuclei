package templates

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/stretchr/testify/require"
)

func queueKinds(queue []protocols.Request) []string {
	kinds := make([]string, 0, len(queue))
	for _, request := range queue {
		switch request.(type) {
		case *http.Request:
			kinds = append(kinds, "http")
		case *dns.Request:
			kinds = append(kinds, "dns")
		default:
			kinds = append(kinds, fmt.Sprintf("%T", request))
		}
	}
	return kinds
}

// The protocols of a multi protocol template run in the order they are
// written, as they do for a YAML template.
func TestJSONTemplateKeepsProtocolOrder(t *testing.T) {
	httpPart := `"requests":[{"method":"GET","path":["{{BaseURL}}"]}]`
	dnsPart := `"dns":[{"name":"{{FQDN}}","type":"A"}]`
	head := `"id":"order-1","info":{"name":"n","author":"a","severity":"info"}`

	for run := 0; run < 30; run++ {
		var httpFirst, dnsFirst Template
		require.NoError(t, httpFirst.UnmarshalJSON([]byte(`{`+head+`,`+httpPart+`,`+dnsPart+`}`)))
		require.NoError(t, dnsFirst.UnmarshalJSON([]byte(`{`+head+`,`+dnsPart+`,`+httpPart+`}`)))

		require.Equal(t, []string{"http", "dns"}, queueKinds(httpFirst.RequestsQueue))
		require.Equal(t, []string{"dns", "http"}, queueKinds(dnsFirst.RequestsQueue))
	}
}
