package protocols

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHostBackoffUnsetIsANoOp(t *testing.T) {
	options := &ExecutorOptions{}

	require.NoError(t, options.HostBackoffWait(context.Background(), "example.test:80"))
	require.NotPanics(t, func() {
		options.HostBackoffObserveDial("example.test:80", errors.New("connection refused"))
	})
}
