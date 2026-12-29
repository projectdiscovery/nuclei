package contextargs

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetaInputMarshalAndUnmarshalString(t *testing.T) {
	input := NewMetaInput()
	input.Input = "https://example.com"
	input.CustomIP = "192.0.2.10"

	encoded, err := input.MarshalString()
	require.NoError(t, err)
	require.Equal(t, "{\"input\":\"https://example.com\",\"customIP\":\"192.0.2.10\"}\n", encoded)

	decoded := NewMetaInput()
	require.NoError(t, decoded.Unmarshal(encoded))
	require.Equal(t, input.Input, decoded.Input)
	require.Equal(t, input.CustomIP, decoded.CustomIP)
}

func TestGetCopyIfHostOutdated(t *testing.T) {
	t.Run("same host and scheme returns original context", func(t *testing.T) {
		ctx := NewWithInput(context.Background(), "http://127.0.0.1:3000")
		updated := GetCopyIfHostOutdated(ctx, "http://127.0.0.1:3000/api/v1")
		require.Same(t, ctx, updated)
		require.Equal(t, "127.0.0.1:3000", updated.MetaInput.Address())
	})

	t.Run("custom port returns updated context with scheme preserved", func(t *testing.T) {
		ctx := NewWithInput(context.Background(), "http://127.0.0.1:3000")
		updated := GetCopyIfHostOutdated(ctx, "http://127.0.0.1:8080/probe")
		require.NotSame(t, ctx, updated)
		require.Equal(t, "http://127.0.0.1:8080", updated.MetaInput.Input)
		require.Equal(t, "127.0.0.1:8080", updated.MetaInput.Address())
		require.Equal(t, "127.0.0.1:3000", ctx.MetaInput.Address())
	})

	t.Run("https scheme without explicit port resolves to 443", func(t *testing.T) {
		ctx := NewWithInput(context.Background(), "http://example.com:3000")
		updated := GetCopyIfHostOutdated(ctx, "https://example.com/login")
		require.NotSame(t, ctx, updated)
		require.Equal(t, "https://example.com", updated.MetaInput.Input)
		require.Equal(t, "example.com:443", updated.MetaInput.Address())
	})

	t.Run("scheme change on default port detects port change", func(t *testing.T) {
		ctx := NewWithInput(context.Background(), "http://example.com")
		updated := GetCopyIfHostOutdated(ctx, "https://example.com/secure")
		require.NotSame(t, ctx, updated)
		require.Equal(t, "https://example.com", updated.MetaInput.Input)
		require.Equal(t, "example.com:443", updated.MetaInput.Address())
	})
}

func TestGetCopyIfAddressOutdated(t *testing.T) {
	t.Parallel()

	t.Run("scheme-less input with https url resolves to 443", func(t *testing.T) {
		t.Parallel()

		ctx := NewWithInput(context.Background(), "127.0.0.1")
		updated := GetCopyIfAddressOutdated(ctx, "https://127.0.0.1/n1")
		require.NotSame(t, ctx, updated)
		require.Equal(t, "https://127.0.0.1", updated.MetaInput.Input)
		require.Equal(t, "127.0.0.1:443", updated.MetaInput.Address())
		require.Equal(t, "127.0.0.1", ctx.MetaInput.Input)
	})

	t.Run("host copy keeps a scheme-less input", func(t *testing.T) {
		t.Parallel()

		// Requests run with this copy, and their events report its input.
		ctx := NewWithInput(context.Background(), "127.0.0.1")
		require.Same(t, ctx, GetCopyIfHostOutdated(ctx, "https://127.0.0.1/n1"))
	})

	t.Run("same scheme and host returns original context", func(t *testing.T) {
		t.Parallel()

		ctx := NewWithInput(context.Background(), "https://127.0.0.1")
		require.Same(t, ctx, GetCopyIfAddressOutdated(ctx, "https://127.0.0.1/n1"))
	})
}

// TestPortDerivesSchemeDefault covers #8738: a portless http or https input has
// no explicit port, so {{Port}} was empty while Address already used 80/443.
// A template that builds an address as {{Host}}:{{Port}} then dials port 0.
func TestPortDerivesSchemeDefault(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"https without a port", "https://example.com/", "443"},
		{"http without a port", "http://example.com/", "80"},
		{"https with a path and query", "https://example.com/a/b?c=d", "443"},
		{"https with an explicit port", "https://example.com:8443/", "8443"},
		{"http with an explicit port", "http://example.com:8080/", "8080"},
		{"bare host with a port keeps it", "example.com:22", "22"},
		{"bare host without a port stays empty", "example.com", ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := NewMetaInput()
			input.Input = test.input
			require.Equal(t, test.want, input.Port(), "MetaInput.Port()")

			ctx := NewWithInput(context.Background(), test.input)
			require.Equal(t, test.want, ctx.Port(), "Context.Port()")
		})
	}

	t.Run("port and address agree for a portless https input", func(t *testing.T) {
		input := NewMetaInput()
		input.Input = "https://example.com/"
		require.Equal(t, "443", input.Port())
		require.Equal(t, "example.com:443", input.Address())
	})
}

func TestSeparateScanGivesTheInputItsOwnScanHash(t *testing.T) {
	input := NewMetaInput()
	input.Input = "https://example.com"
	shared := input.GetScanHash("template")

	child := input.Clone()
	require.Equal(t, shared, child.GetScanHash("template"), "a clone keeps the scan of its source")

	child.SeparateScan()
	separate := child.GetScanHash("template")
	require.NotEqual(t, shared, separate, "a separate scan has its own hash")
	require.Equal(t, separate, child.Clone().GetScanHash("template"), "a clone of it keeps that hash")
	require.Equal(t, shared, input.GetScanHash("template"), "the source keeps its hash")
}

// TestInputHelpersAcceptAnUpperCaseScheme checks that a target whose scheme is
// not lower case gives the same address, host, port and network port as the
// same target written with a lower-case scheme.
func TestInputHelpersAcceptAnUpperCaseScheme(t *testing.T) {
	tests := []struct {
		target, lower, address, port string
	}{
		{"HTTP://example.com/a", "http://example.com/a", "example.com:80", "80"},
		{"Https://example.com:8443/a", "https://example.com:8443/a", "example.com:8443", "8443"},
	}
	for _, test := range tests {
		upper := &MetaInput{Input: test.target}
		want := &MetaInput{Input: test.lower}
		require.Equal(t, test.address, upper.Address(), test.target)
		require.Equal(t, want.Hostname(), upper.Hostname(), test.target)
		require.Equal(t, test.port, upper.Port(), test.target)
		upperURL, err := upper.URL()
		require.NoError(t, err, test.target)
		require.Equal(t, "example.com", upperURL.Hostname(), test.target)

		upperCtx := NewWithInput(context.Background(), test.target)
		wantCtx := NewWithInput(context.Background(), test.lower)
		require.Equal(t, test.port, upperCtx.Port(), test.target)
		require.NoError(t, upperCtx.UseNetworkPort("22", ""), test.target)
		require.NoError(t, wantCtx.UseNetworkPort("22", ""), test.target)
		require.Equal(t, wantCtx.MetaInput.Input, upperCtx.MetaInput.Input, test.target)
	}
}
