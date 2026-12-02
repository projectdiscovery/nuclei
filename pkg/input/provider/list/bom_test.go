package list

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// A list saved by a Windows editor starts with a UTF-8 byte order mark. It must
// not become part of the first target.
func TestScanInputFromReaderStripsByteOrderMark(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{hostMap: hm, ipOptions: &ipOptions{IPV4: true}, profiles: targetprofile.NewRegistry(t.TempDir())}
	defer input.Close()

	lines := "\ufeffhttp://first.example.test\nhttp://second.example.test\n"
	require.NoError(t, input.scanInputFromReader("", strings.NewReader(lines)))

	var got []string
	input.Iterate(func(m *contextargs.MetaInput) bool {
		got = append(got, m.Input)
		return true
	})
	require.ElementsMatch(t, []string{"http://first.example.test", "http://second.example.test"}, got)
}
