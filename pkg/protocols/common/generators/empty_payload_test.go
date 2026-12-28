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

// A custom file loader leaves payload validation to loading, so a second
// payload that holds no value must still be checked whatever order the map is
// walked in.
func TestEmptyPayloadListIsReportedWithCustomLoader(t *testing.T) {
	catalogInstance := disk.NewCatalog("")
	opts := getOptions(false)
	opts.LoadHelperFileFunction = func(string, string, catalog.Catalog) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("admin\n")), nil
	}
	payloads := map[string]interface{}{
		"username": "words.txt",
		"password": []interface{}{},
	}
	for i := 0; i < 100; i++ {
		_, err := New(payloads, ClusterBombAttack, "", catalogInstance, "", opts)
		require.ErrorContains(t, err, "password")
	}

	g := &PayloadGenerator{options: opts, catalog: catalogInstance}
	_, err := g.loadPayloads(map[string]interface{}{"password": []interface{}{}}, "")
	require.ErrorContains(t, err, "password")
}
