package yaml

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPreProcessEmptyDirectiveAtEndOfFile(t *testing.T) {
	for _, input := range []string{"# !include:", "key: # !include:"} {
		require.NotPanics(t, func() {
			_, _ = PreProcess([]byte(input), "/tmp/template.yaml")
		}, input)
	}
}
