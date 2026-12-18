package http

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// countingFormat counts how often the provider parses the input.
type countingFormat struct{ parses int }

func (f *countingFormat) Name() string                          { return "counting-test" }
func (f *countingFormat) SetOptions(formats.InputFormatOptions) {}
func (f *countingFormat) Parse(_ io.Reader, cb formats.ParseReqRespCallback, _ string) error {
	f.parses++
	for _, raw := range []string{"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n", "GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"} {
		rr, err := types.ParseRawRequestWithURL(raw, "https://example.com")
		if err != nil {
			return err
		}
		cb(rr)
	}
	return nil
}

// Iterate runs once per template: the input must be parsed once, not once per
// template, so the format warnings are not repeated and nothing is regenerated.
func TestHttpInputProviderParsesInputOnce(t *testing.T) {
	format := &countingFormat{}
	providersList = append(providersList, format)
	t.Cleanup(func() { providersList = providersList[:len(providersList)-1] })

	provider, err := NewHttpInputProvider(&HttpMultiFormatOptions{InputMode: "counting-test", InputContents: "x"})
	require.NoError(t, err)
	require.Equal(t, int64(2), provider.Count())

	var seen []*contextargs.MetaInput
	for template := 0; template < 3; template++ {
		count := 0
		provider.Iterate(func(value *contextargs.MetaInput) bool {
			count++
			seen = append(seen, value)
			return true
		})
		require.Equal(t, 2, count)
	}
	require.Equal(t, 1, format.parses)

	// every iteration works on its own copy of the request
	require.NotSame(t, seen[0].ReqResp, seen[2].ReqResp)
}
