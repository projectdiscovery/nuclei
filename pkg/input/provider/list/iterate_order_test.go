package list

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// Iterate hands every stored input to each pass, once each, in the same order
// every time: the engine makes one pass per template and pairs the position in
// the pass with the resume index it saves.
func TestIterateReturnsEveryInputOnceInStableOrder(t *testing.T) {
	supplied := []string{
		"https://a.example.com/",
		"b.example.com",
		"https://c.example.com:8443/path?x=1",
		"192.0.2.1",
		"https://d.example.com/#/route",
	}
	input := newExcludeTestProvider(t, supplied...)

	pass := func() []string {
		var got []string
		input.Iterate(func(value *contextargs.MetaInput) bool {
			got = append(got, value.Input)
			return true
		})
		return got
	}

	first := pass()
	require.Len(t, first, len(supplied), "every input is handed over once")
	require.Equal(t, first, pass(), "the order is stable across passes")
	require.ElementsMatch(t, supplied, first, "the inputs are the ones supplied")
}
