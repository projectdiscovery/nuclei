package nuclei

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	pkgtypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A target line longer than bufio.Scanner's default 64 KiB token limit must
// not stop LoadTargetsFromReader and drop every target after it.
func TestLoadTargetsFromReaderLongLine(t *testing.T) {
	e := &NucleiEngine{opts: pkgtypes.DefaultOptions(), inputProvider: provider.NewSimpleInputProvider()}
	long := "http://192.0.2.1/?q=" + strings.Repeat("a", 70*1024)
	e.LoadTargetsFromReader(strings.NewReader(strings.Join([]string{"192.0.2.20", long, "192.0.2.21"}, "\n")), false)
	require.EqualValues(t, 3, e.inputProvider.Count())
}
