package signer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTrailingSignature guards the difference between a template that is signed
// and one that merely quotes the signature marker: only a marker on the last
// non-empty line, carrying a hex digest, is a signature.
func TestTrailingSignature(t *testing.T) {
	tests := []struct {
		name     string
		data     string
		expected bool
	}{
		{
			name:     "trailing signature",
			data:     "id: a\ninfo:\n  name: a\n# digest: 4a0a0047\n",
			expected: true,
		},
		{
			name:     "trailing signature with a fragment",
			data:     "id: a\n# digest: 4a0a0047:fragment\n",
			expected: true,
		},
		{
			name:     "trailing current signature",
			data:     "id: a\n# digest-v2: 4a0a0047:fragment\n",
			expected: true,
		},
		{
			name:     "trailing current marker without a hex digest",
			data:     "id: a\n# digest-v2: see the signing docs\n",
			expected: false,
		},
		{
			name:     "marker quoted in the body",
			data:     "id: a\ninfo:\n  # digest: see the signing docs\n  name: a\n",
			expected: false,
		},
		{
			name:     "trailing marker without a hex digest",
			data:     "id: a\n# digest: see the signing docs\n",
			expected: false,
		},
		{
			name:     "trailing marker with an empty digest",
			data:     "id: a\n# digest: \n",
			expected: false,
		},
		{
			name:     "no marker",
			data:     "id: a\ninfo:\n  name: a\n",
			expected: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signature := TrailingSignature([]byte(tt.data))
			require.Equal(t, tt.expected, len(signature) > 0)
		})
	}
}
