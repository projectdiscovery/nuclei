package format

import (
	"encoding/json"
	"math"
	"testing"
)

// Two NaN keys are two map entries with the same sort key. Their order in the
// report must not depend on map iteration.
func TestNormalizeMetadataMapNaNKeysAreOrdered(t *testing.T) {
	seen := map[string]struct{}{}
	for i := 0; i < 300; i++ {
		in := map[interface{}]interface{}{
			math.NaN(): "first",
			math.NaN(): "second",
			math.NaN(): "third",
		}
		out, err := json.Marshal(normalizeMetadataMap(in))
		if err != nil {
			t.Fatal(err)
		}
		seen[string(out)] = struct{}{}
	}
	if len(seen) != 1 {
		t.Fatalf("got %d different outputs: %v", len(seen), seen)
	}
}
