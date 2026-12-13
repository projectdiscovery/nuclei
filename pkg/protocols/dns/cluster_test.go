package dns

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsClusterable(t *testing.T) {
	require.True(t, (&Request{Name: "{{FQDN}}"}).IsClusterable())
	require.False(t, (&Request{Name: "{{FQDN}}", ID: "x"}).IsClusterable())
	require.False(t, (&Request{Name: "{{FQDN}}", Trace: true}).IsClusterable())
	require.False(t, (&Request{Name: "{{FQDN}}", Resolvers: []string{"1.1.1.1"}}).IsClusterable())
}

// Requests with payloads differ by their payload sets, which TmplClusterKey
// does not hash. Two templates with the same name and different payloads
// would share a key and the clustered request would run only the first
// template's payloads, so they must not be clustered.
func TestIsClusterableWithPayloads(t *testing.T) {
	first := &Request{Name: "{{sub}}.{{FQDN}}", Payloads: map[string]interface{}{"sub": []string{"www"}}}
	second := &Request{Name: "{{sub}}.{{FQDN}}", Payloads: map[string]interface{}{"sub": []string{"mail"}}}
	require.Equal(t, first.TmplClusterKey(), second.TmplClusterKey())
	require.False(t, first.IsClusterable())
	require.False(t, second.IsClusterable())
}
