package code

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// a flow of code("code"); code("step") exports the first request's output under
// code_, so the second request clears only the prefix it writes itself
func TestDropInheritedOutputKeepsAnotherRequestsOutput(t *testing.T) {
	options := &protocols.ExecutorOptions{Options: &types.Options{}, IsMultiProtocol: true, TemplateID: "flow"}
	request := &Request{ID: "step", options: options}

	input := contextargs.NewWithInput(context.Background(), "example.com")
	templateCtx := options.GetTemplateCtx(input.MetaInput)
	templateCtx.Set("code_response", "the first request's output")
	templateCtx.Set("step_response", "the second request's earlier output")

	data := output.InternalEvent{"code_response": "the first request's output", "step_response": "the second request's earlier output"}
	request.dropInheritedOutput(input, data, false)

	require.Equal(t, "the first request's output", data["code_response"], "the first request's output was cleared")
	require.NotContains(t, data, "step_response", "the second request's earlier output was kept")
	kept, _ := templateCtx.Get("code_response")
	require.Equal(t, "the first request's output", kept, "the first request's output was cleared from the template context")
}
