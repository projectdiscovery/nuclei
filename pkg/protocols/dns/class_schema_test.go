package dns

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The published schema is what an editor validates a template against, so every
// spelling classToInt accepts has to be in the class enum. A template with
// `class: ch` runs, and the schema has to accept it too.
func TestClassEnumCoversEveryAcceptedSpelling(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "nuclei-jsonschema.json"))
	require.NoError(t, err)

	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema))

	class, ok := schema.Defs["dns.Request"].Properties["class"]
	require.True(t, ok, "the schema documents the dns class")
	require.NotEmpty(t, class.Enum)

	// every spelling the parser accepts, in both cases
	for _, spelling := range []string{"inet", "csnet", "chaos", "hesiod", "none", "any", "IN", "CS", "CH", "HS", "in", "cs", "ch", "hs"} {
		require.Contains(t, class.Enum, spelling,
			"the schema must accept class %q, which the parser reads", spelling)
	}
}
