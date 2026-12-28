package templates //nolint:testpackage // it builds the unexported ClusterExecuter

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	commoninteractsh "github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	tmplexecutils "github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
)

// the key the summary reads, see tmplexec/utils
const interactshUnavailableStatKey = "interactsh-unavailable-requests"

// A clustered request runs the protocol directly, so it never passes through the
// runner that records a template which could not run for want of an interaction
// URL. Each member has to be counted under its own template ID: the summary names
// templates, and the cluster has no ID of its own.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults
func TestClusterReportsEveryMemberWithoutAnInteractshClient(t *testing.T) {
	stats.NewEntry(interactshUnavailableStatKey, "Found %d template[s] that could not run without an interactsh client")
	tmplexecutils.ResetInteractshUnavailable()

	failure := fmt.Errorf("could not evaluate helper expressions: %w",
		commoninteractsh.ErrInteractshClientNotInitialized)
	cluster := &ClusterExecuter{
		requests:     failingRequest{err: failure},
		templateType: templateTypes.HTTPProtocol,
		operators:    []*clusteredOperator{{templateID: "a"}, {templateID: "b"}},
		options:      &protocols.ExecutorOptions{Options: &types.Options{}, Output: testutils.NewMockOutputWriter(false)},
	}
	input := contextargs.NewWithInput(context.Background(), "http://127.0.0.1")

	_, err := cluster.Execute(scan.NewScanContext(context.Background(), input))
	require.Error(t, err)
	require.True(t, errors.Is(err, commoninteractsh.ErrInteractshClientNotInitialized))

	require.Equal(t, int64(2), stats.GetValue(interactshUnavailableStatKey),
		"both members are counted, and the cluster is not counted as a third")
	require.NotEmpty(t, tmplexecutils.InteractshUnavailableCause(), "the cause reaches the summary")
	require.ElementsMatch(t, []string{"a", "b"}, cluster.MemberTemplateIDs())
}

// With -ni the user turned interactsh off, so a clustered request without an
// interaction URL is what they asked for: no member is counted and no cause is
// recorded, and the request error is still returned.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults
func TestClusterRecordsNothingWhenInteractshIsDisabled(t *testing.T) {
	stats.NewEntry(interactshUnavailableStatKey, "Found %d template[s] that could not run without an interactsh client")
	tmplexecutils.ResetInteractshUnavailable()

	failure := fmt.Errorf("could not evaluate helper expressions: %w",
		commoninteractsh.ErrInteractshClientNotInitialized)
	cluster := &ClusterExecuter{
		requests:     failingRequest{err: failure},
		templateType: templateTypes.HTTPProtocol,
		operators:    []*clusteredOperator{{templateID: "a"}, {templateID: "b"}},
		options: &protocols.ExecutorOptions{
			Options: &types.Options{NoInteractsh: true},
			Output:  testutils.NewMockOutputWriter(false),
		},
	}
	input := contextargs.NewWithInput(context.Background(), "http://127.0.0.1")

	_, err := cluster.Execute(scan.NewScanContext(context.Background(), input))
	require.Error(t, err)
	require.True(t, errors.Is(err, commoninteractsh.ErrInteractshClientNotInitialized))

	require.Equal(t, int64(0), stats.GetValue(interactshUnavailableStatKey), "nothing is counted with -ni")
	require.Empty(t, tmplexecutils.InteractshUnavailableCause(), "no cause is recorded with -ni")
}
