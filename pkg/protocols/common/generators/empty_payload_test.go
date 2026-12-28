package generators

import (
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/stretchr/testify/require"
)

// TestEmptyPayloadFileIsReported pins a payload file that holds no line: the
// file exists, so validation passes, and the generator ends up with an empty
// payload, which runs the template for zero requests and reports success.
func TestEmptyPayloadFileIsReported(t *testing.T) {
	catalogInstance := disk.NewCatalog("")
	opts := getOptions(false)
	// a payload file with no line, served the way the default loader serves a
	// file that exists and is empty
	opts.LoadHelperFileFunction = func(string, string, catalog.Catalog) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("")), nil
	}

	_, err := New(map[string]interface{}{"username": "empty.txt"}, BatteringRamAttack, "", catalogInstance, "", opts)
	require.Error(t, err, "a payload file with no lines must be reported, not run zero requests")
	require.Contains(t, err.Error(), "username")
}
