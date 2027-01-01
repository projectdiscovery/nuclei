package generic_test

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
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/generic"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

type recordingFileRequest struct {
	protocols.Request
	received []string
}

func (*recordingFileRequest) Type() templateTypes.ProtocolType {
	return templateTypes.FileProtocol
}

func (r *recordingFileRequest) ExecuteWithResults(
	in *contextargs.Context, _ output.InternalEvent, _ output.InternalEvent, _ protocols.OutputEventCallback,
) error {
	r.received = append(r.received, in.MetaInput.Input)
	return nil
}

//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestGenericExecutePassesSMBTargetsToFileProtocol(t *testing.T) {
	t.Parallel()

	targets := []string{
		`smb://fs01/backup/`,
		`smb://auditor:secret@fs01:1445/backup/a.txt`,
		`\\fs01\backup\docs\`,
	}

	req := &recordingFileRequest{}
	engine := generic.NewGenericEngine(
		[]protocols.Request{req},
		&protocols.ExecutorOptions{
			TemplateID:  "smb-file-test",
			Options:     &types.Options{},
			InputHelper: input.NewHelper(),
		},
		nil,
	)

	for _, target := range targets {
		scanCtx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		require.NoError(t, engine.ExecuteWithResults(scanCtx))
	}

	require.Equal(t, targets, req.received)
}
