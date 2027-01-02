package dslmarkers

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/dsl"
)

// TestNeedleTableCoversDSLRegistry walks every function dsl registers and fails
// when one that takes a needle is missing from needleTable, so a helper added to
// dsl cannot reopen the hole the icontains spellings left open.
func TestNeedleTableCoversDSLRegistry(t *testing.T) {
	registered := make(map[string]struct{}, len(dsl.FunctionNames))
	for _, name := range dsl.FunctionNames {
		registered[normalizeFunctionName(name)] = struct{}{}
	}
	if len(registered) == 0 {
		t.Fatal("dsl registers no functions, so this walk checks nothing")
	}

	for name := range registered {
		if !takesNeedleByName(name) {
			continue
		}
		_, inTable := needleTable[name]
		_, lookalike := needleLookalikes[name]
		if !inTable && !lookalike {
			t.Errorf("dsl function %q carries a needle family name and is classified as neither a needle nor a lookalike", name)
		}
		if inTable && lookalike {
			t.Errorf("dsl function %q is classified both as a needle and as a lookalike", name)
		}
	}

	for name := range needleTable {
		if _, ok := registered[name]; !ok {
			t.Errorf("needleTable names %q, which dsl does not register", name)
		}
	}
}

// needleLookalikes are the registered functions whose name carries a needle
// family stem but whose arguments are not needles: an empty value there changes
// what the call returns instead of making it true for every response. Each one
// carries the reason, so classifying it is a decision and not a silence.
var needleLookalikes = map[string]string{
	"replaceregex": "replace_regex(input, pattern, replacement) with an empty pattern inserts the replacement between every character; the call returns a changed string, not a match",
}

// needleFamilyStems are the name stems a needle-taking dsl function carries, so
// the registry walk can tell which registered names the table has to hold.
var needleFamilyStems = []string{"contains", "startswith", "endswith", "regex"}

// takesNeedleByName reports whether a dsl function name carries a needle family
// stem, which is the test's own rule for which registered names the table must
// hold. It is deliberately broader than the table: a new icontains_* or regex_*
// spelling lands here and fails the walk until the table names it.
func takesNeedleByName(name string) bool {
	for _, stem := range needleFamilyStems {
		if strings.Contains(name, stem) {
			return true
		}
	}

	return false
}
