package generators

import (
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// With a custom helper file loader, validate used to return as soon as it met
// a payload given as a file name, so whether a later empty payload set was
// rejected depended on the map iteration order.
func TestValidateChecksEveryPayloadWithHelperLoader(t *testing.T) {
	options := &types.Options{
		LoadHelperFileFunction: func(string, string, catalog.Catalog) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("a\nb\n")), nil
		},
	}
	g := &PayloadGenerator{options: options}

	for i := 0; i < 100; i++ {
		payloads := map[string]interface{}{
			"file":  "payloads.txt",
			"empty": []interface{}{},
		}
		err := g.validate(payloads, "")
		require.Error(t, err, "iteration %d", i)
		require.Contains(t, err.Error(), "empty")
	}
}
