package multiproto_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/multiproto"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// blockRequest is a block of the given protocol that sends nothing and counts
// its executions.
type blockRequest struct {
	protocols.Request

	protocolType templateTypes.ProtocolType
	calls        *int
}

func (r blockRequest) Type() templateTypes.ProtocolType { return r.protocolType }

func (r blockRequest) GetID() string { return "" }

func (r blockRequest) ExecuteWithResults(
	*contextargs.Context, output.InternalEvent, output.InternalEvent, protocols.OutputEventCallback,
) error {
	*r.calls++

	return nil
}

// A block whose protocol cannot take the input is skipped, and the blocks after
// it still run: the file input transform has nothing to send for a URL target,
// while the http block of the same template does. On dev the engine returns
// from the whole template when a transform comes back empty, so the http block
// never runs (#5995).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults
func TestBlockWithoutInputKeepsLaterBlocks(t *testing.T) {
	// The target carries a port on purpose: the file input transform refuses a
	// input with a port before it looks at anything else, which makes "no input
	// to send" true on every platform. Without the port the filepath branch asks
	// the filesystem, and Windows answers differently from Linux for the same
	// URL, which made the premise of this test platform dependent.
	const target = "https://example.com:8443/path"

	// the premise of this test, asserted rather than assumed: the file protocol
	// has no input to send for a URL target
	require.Empty(t, input.NewHelper().Transform(target, templateTypes.FileProtocol))

	var fileCalls, httpCalls int

	engine := multiproto.NewMultiProtocol(
		[]protocols.Request{
			blockRequest{protocolType: templateTypes.FileProtocol, calls: &fileCalls},
			blockRequest{protocolType: templateTypes.HTTPProtocol, calls: &httpCalls},
		},
		&protocols.ExecutorOptions{
			TemplateID:  "t",
			Options:     &types.Options{},
			InputHelper: input.NewHelper(),
		},
		nil,
	)
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))

	require.NoError(t, engine.ExecuteWithResults(ctx))

	require.Zero(t, fileCalls, "the file block has no input to send for a URL")
	require.Equal(t, 1, httpCalls, "the http block of the same template must still run")
}
