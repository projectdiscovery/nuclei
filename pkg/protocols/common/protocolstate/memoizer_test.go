package protocolstate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMemoKeySeparatesArguments(t *testing.T) {
	// a plain ":" join gives both calls the same key
	require.NotEqual(t,
		MemoKey("connect", "exec", "host", 5432, "a:b", "c"),
		MemoKey("connect", "exec", "host", 5432, "a", "b:c"))
	require.NotEqual(t, MemoKey("f", "a", "b"), MemoKey("f", "a\",\"b"))
	require.Equal(t, MemoKey("connect", "exec", "host", 1), MemoKey("connect", "exec", "host", 1))
	require.NotEqual(t, MemoKey("connect", 1), MemoKey("isUp", 1))
	require.NotContains(t, MemoKey("connect", "s3cret:pw"), "s3cret")
}
