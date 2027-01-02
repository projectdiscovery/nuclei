package nuclei

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func loadedTargets(t *testing.T, e *NucleiEngine) []string {
	t.Helper()
	var got []string
	e.inputProvider.Iterate(func(m *contextargs.MetaInput) bool {
		got = append(got, m.Input)
		return true
	})
	return got
}

// A list saved by a Windows editor starts with a UTF-8 byte order mark. It
// must not become part of the first target.
func TestLoadTargetsFromReaderStripsByteOrderMark(t *testing.T) {
	ne, err := NewNucleiEngineCtx(context.Background())
	require.NoError(t, err)
	defer ne.Close()

	ne.LoadTargetsFromReader(strings.NewReader("\ufeffhttp://first.example.test\nhttp://second.example.test\nhttp://third.example.test\n"), false)
	require.ElementsMatch(t, []string{"http://first.example.test", "http://second.example.test", "http://third.example.test"}, loadedTargets(t, ne))
}

// Only the first line may lose a BOM; one on a later line is data.
func TestLoadTargetsFromReaderKeepsLaterByteOrderMark(t *testing.T) {
	ne, err := NewNucleiEngineCtx(context.Background())
	require.NoError(t, err)
	defer ne.Close()

	ne.LoadTargetsFromReader(strings.NewReader("\ufeffhttp://first.example.test\n\ufeffhttp://second.example.test\n"), false)
	require.ElementsMatch(t, []string{"http://first.example.test", "\ufeffhttp://second.example.test"}, loadedTargets(t, ne))
}
