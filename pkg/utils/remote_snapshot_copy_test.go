package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The store copies the bytes on the way in, so it has to hand out its own copy
// on the way out too. A caller that trims, rewrites or reuses the slice it got
// back must not change the template the next reader parses.
func TestRemoteTemplateSnapshotGetReturnsItsOwnCopy(t *testing.T) {
	snapshots := &RemoteTemplateSnapshots{}
	const stored = "id: original\n"

	snapshots.SetRemoteTemplateSnapshot("https://example.test/a.yaml", []byte(stored))

	first, ok := snapshots.GetRemoteTemplateSnapshot("https://example.test/a.yaml")
	require.True(t, ok)
	require.Equal(t, stored, string(first))

	first[0] = 'X'

	second, ok := snapshots.GetRemoteTemplateSnapshot("https://example.test/a.yaml")
	require.True(t, ok)
	require.Equal(t, stored, string(second))
}

// The same rule from the other side: the caller's own slice must not become the
// stored one.
func TestRemoteTemplateSnapshotSetKeepsTheCallersSliceOut(t *testing.T) {
	snapshots := &RemoteTemplateSnapshots{}
	const stored = "id: original\n"

	body := []byte(stored)
	snapshots.SetRemoteTemplateSnapshot("https://example.test/b.yaml", body)
	body[0] = 'X'

	got, ok := snapshots.GetRemoteTemplateSnapshot("https://example.test/b.yaml")
	require.True(t, ok)
	require.Equal(t, stored, string(got))
}
