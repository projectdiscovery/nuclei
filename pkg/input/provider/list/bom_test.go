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
// not become part of any target, including the first target of each
// concatenated file.
func TestScanInputFromReaderStripsByteOrderMark(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{hostMap: hm, ipOptions: &ipOptions{IPV4: true}, profiles: targetprofile.NewRegistry(t.TempDir())}
	defer input.Close()

	// a list built with `cat a.txt b.txt` carries a BOM at the start of each file
	lines := "\ufeffhttp://first.example.test\n\ufeffhttp://second.example.test\nhttp://third.example.test\n"
	require.NoError(t, input.scanInputFromReader("", strings.NewReader(lines)))

	var got []string
	input.Iterate(func(m *contextargs.MetaInput) bool {
		got = append(got, m.Input)
		return true
	})
	require.ElementsMatch(t, []string{"http://first.example.test", "http://second.example.test", "http://third.example.test"}, got)
}
