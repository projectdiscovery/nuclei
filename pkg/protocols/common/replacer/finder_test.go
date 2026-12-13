package replacer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestFinderDrivesReplace covers the exported walk: resolving the placeholders
// of a template through Finder, in order, gives what Replace gives.
func TestFinderDrivesReplace(t *testing.T) {
	for _, tc := range []struct {
		template string
		values   map[string]any
	}{
		{template: "{{a}}", values: map[string]any{"a": "A"}},
		{template: "{{a}}-{{b}}-{{c}}", values: map[string]any{"a": "A", "b": "B"}},
		{template: "§a§ and {{a}}", values: map[string]any{"a": "A"}},
		{template: "{{unknown}} {{a}}", values: map[string]any{"a": "A"}},
		{template: "no markers", values: map[string]any{"a": "A"}},
		{template: "{{a}}", values: nil},
	} {
		t.Run(tc.template, func(t *testing.T) {
			finder := NewFinder(tc.template, tc.values)

			var out []byte
			written := 0
			for pos := finder.Next(0); pos >= 0; {
				value, end, ok := finder.Resolve(pos)
				if !ok {
					pos = finder.Next(pos + 1)
					continue
				}

				out = append(out, tc.template[written:pos]...)
				out = append(out, value...)
				written = end
				pos = finder.Next(end)
			}
			out = append(out, tc.template[written:]...)

			require.Equal(t, Replace(tc.template, tc.values), string(out))
		})
	}
}
