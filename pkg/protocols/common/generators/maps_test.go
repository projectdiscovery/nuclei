package generators

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMergeMapsMany(t *testing.T) {
	got := MergeMapsMany(map[string]interface{}{"a": []string{"1", "2"}, "c": "5"}, map[string][]string{"b": {"3", "4"}})
	require.Equal(t, map[string][]string{
		"a": {"1", "2"},
		"b": {"3", "4"},
		"c": {"5"},
	}, got, "could not get correct merged map")
}

// Dynamic values set from a JS flow arrive as []interface{}. Slices must
// expand like their []string counterparts instead of being silently dropped,
// which would remove the key from iterate-all expansion. Typed scalars and
// maps are not expandable, so they must be left out and keep their original
// type in the caller's values instead of being turned into strings.
func TestMergeMapsManyExpandsOnlySlices(t *testing.T) {
	got := MergeMapsMany(map[string]interface{}{
		"ids":   []interface{}{"1", 2, 3.5},
		"port":  8080,
		"ratio": 1.5,
		"flag":  true,
		"meta":  map[string]interface{}{"k": "v"},
		"empty": nil,
	})
	require.Equal(t, map[string][]string{
		"ids": {"1", "2", "3.5"},
	}, got, "only slices must be expanded")
}

func TestMergeMapsAndExpand(t *testing.T) {
	m1 := map[string]interface{}{"a": "1"}
	m2 := map[string]interface{}{"b": "2"}
	out := MergeMaps(m1, m2)
	if out["a"].(string) != "1" || out["b"].(string) != "2" {
		t.Fatalf("unexpected merge: %#v", out)
	}
	flat := map[string]string{"x": "y"}
	exp := ExpandMapValues(flat)
	if len(exp["x"]) != 1 || exp["x"][0] != "y" {
		t.Fatalf("unexpected expand: %#v", exp)
	}
}

func TestIteratorRemaining(t *testing.T) {
	g, err := New(map[string]interface{}{"k": []interface{}{"a", "b"}}, BatteringRamAttack, "", nil, "", nil)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	it := g.NewIterator()
	if it.Total() != 2 || it.Remaining() != 2 {
		t.Fatalf("unexpected totals: %d %d", it.Total(), it.Remaining())
	}
	_, _ = it.Value()
	if it.Remaining() != 1 {
		t.Fatalf("unexpected remaining after one: %d", it.Remaining())
	}
}
