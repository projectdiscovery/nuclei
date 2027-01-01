package index

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

func TestMetadataAffectedVersions(t *testing.T) {
	for name, tc := range map[string]struct {
		value any
		want  []string
	}{
		"one":       {value: " < 1.22.1 ", want: []string{"< 1.22.1"}},
		"list":      {value: []any{">= 2.0, < 2.3.4", "< 1.0"}, want: []string{">= 2.0, < 2.3.4", "< 1.0"}},
		"malformed": {value: []any{"< 1.0", 2.0}, want: nil},
		"blank":     {value: []any{"< 1.0", " "}, want: nil},
		"strings":   {value: []string{"< 3"}, want: []string{"< 3"}},
		"missing":   {value: nil, want: nil},
		"wrong":     {value: 12, want: nil},
	} {
		tpl := &templates.Template{Info: model.Info{Metadata: map[string]any{"affected-versions": tc.value}}}
		require.Equal(t, tc.want, NewMetadataFromTemplate("t.yaml", tpl).AffectedVersions, name)
	}
}
