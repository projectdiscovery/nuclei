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

func TestRemoteTemplateSnapshotSetReturnsCallerOwnedBytes(t *testing.T) {
	const url = "https://example.test/template.yaml"
	const original = "id: first\n"
	const contender = "id: second\n"
	for _, tc := range []struct {
		name    string
		preload bool
	}{
		{name: "winning caller"},
		{name: "later caller", preload: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshots := &RemoteTemplateSnapshots{}
			input := []byte(original)
			if tc.preload {
				snapshots.SetRemoteTemplateSnapshot(url, input)
				input = []byte(contender)
			}

			returned := snapshots.SetRemoteTemplateSnapshot(url, input)
			require.Equal(t, original, string(returned))
			returned[0] = 'X'
			got, ok := snapshots.GetRemoteTemplateSnapshot(url)
			require.True(t, ok)
			require.Equal(t, original, string(got))
		})
	}
}
