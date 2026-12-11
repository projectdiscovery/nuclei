//go:build linux || darwin

package code

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestCodeProtocolReleasesItsSourceFile pins the temporary file gozero creates
// for a code request's source.
//
// Compile writes the source to a temp file and keeps it for the life of the
// request, but nothing ever closes or removes it: the input source of each run
// is cleaned up, the template source is not. Every compiled code template
// therefore holds an open descriptor and leaves its source on disk.
func TestCodeProtocolReleasesItsSourceFile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	request, info := newTestRequest(t, []string{"sh"}, "echo hi")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.TemporaryDirectory = dir

	require.NoError(t, request.Compile(executerOpts))

	// the source is written per run, so a second target must work as well
	for range 2 {
		var got output.InternalEvent
		err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ""), nil, nil,
			func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			})
		require.NoError(t, err)
		require.Equal(t, "hi", got["response"])
	}

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.Empty(t, names, "compiling and running a code request must not leave its source file behind")
}
