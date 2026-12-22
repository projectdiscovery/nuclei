package generators

import (
	"os"
	"sync"
	"testing"
)

func TestParseEnvVars(t *testing.T) {
	old := os.Environ()
	// set a scoped env var
	_ = os.Setenv("NUCLEI_TEST_K", "V1")
	t.Cleanup(func() {
		// restore
		for _, kv := range old {
			parts := kv
			_ = parts // nothing, environment already has superset; best-effort cleanup below
		}
		_ = os.Unsetenv("NUCLEI_TEST_K")
	})
	vars := parseEnvVars()
	if vars["NUCLEI_TEST_K"] != "V1" {
		t.Fatalf("expected V1, got %v", vars["NUCLEI_TEST_K"])
	}
}

func TestEnvVarsMemoization(t *testing.T) {
	// reset the memoized map and the guard that fills it: a run that repeats
	// this test would otherwise find the guard spent and read a nil map.
	resetEnvVars := func() {
		envVars = nil
		envVarsOnce = sync.Once{}
	}
	resetEnvVars()
	t.Cleanup(resetEnvVars)
	_ = os.Setenv("NUCLEI_TEST_MEMO", "A")
	t.Cleanup(func() { _ = os.Unsetenv("NUCLEI_TEST_MEMO") })
	v1 := EnvVars()["NUCLEI_TEST_MEMO"]
	// change env after memoization
	_ = os.Setenv("NUCLEI_TEST_MEMO", "B")
	v2 := EnvVars()["NUCLEI_TEST_MEMO"]
	if v1 != "A" || v2 != "A" {
		t.Fatalf("memoization failed: %v %v", v1, v2)
	}
}

// A variable set to an empty value maps to "", not to the whole "KEY=" entry.
func TestParseEnvVarsEmptyValue(t *testing.T) {
	t.Setenv("NUCLEI_TEST_EMPTY", "")
	t.Setenv("NUCLEI_TEST_EQ", "a=b")
	vars := parseEnvVars()
	if got, ok := vars["NUCLEI_TEST_EMPTY"]; !ok || got != "" {
		t.Fatalf("expected empty value, got %q (present=%v)", got, ok)
	}
	if got := vars["NUCLEI_TEST_EQ"]; got != "a=b" {
		t.Fatalf("expected a=b, got %q", got)
	}
}

func TestSliceToMap(t *testing.T) {
	got := SliceToMap([]string{"a=1", "empty=", "eq=x=y", "noseparator", "=novalue"}, "=")
	want := map[string]interface{}{"a": "1", "empty": "", "eq": "x=y"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("key %q: got %q, want %q (map %v)", k, got[k], v, got)
		}
	}
}
