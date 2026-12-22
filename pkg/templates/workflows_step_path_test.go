package templates

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStepPathFromWorkflow(t *testing.T) {
	cases := []struct {
		name         string
		workflowPath string
		stepPath     string
		want         string
	}{
		{"a step next to its workflow", "templates/workflows/a.yaml", "leaf.yaml", "templates/workflows/leaf.yaml"},
		{"a step in a subdirectory", "templates/workflows/a.yaml", "sub/leaf.yaml", "templates/workflows/sub/leaf.yaml"},
		{"an absolute step is left alone", "templates/workflows/a.yaml", "/opt/leaf.yaml", "/opt/leaf.yaml"},
		{"a step url is left alone", "templates/workflows/a.yaml", "https://example.com/leaf.yaml", "https://example.com/leaf.yaml"},
		// The parser fetches a URL as given, so a scheme written in upper case
		// still names a URL and must not be resolved against the workflow.
		{"a step url in upper case is left alone", "templates/workflows/a.yaml", "HTTP://example.com/leaf.yaml", "HTTP://example.com/leaf.yaml"},
		{"a workflow url leaves the step alone", "https://example.com/a.yaml", "leaf.yaml", "leaf.yaml"},
		{"a workflow url in upper case leaves the step alone", "HTTPS://example.com/a.yaml", "leaf.yaml", "leaf.yaml"},
		{"no step", "templates/workflows/a.yaml", "", ""},
		{"no workflow", "", "leaf.yaml", "leaf.yaml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, stepPathFromWorkflow(tc.workflowPath, tc.stepPath))
		})
	}
}

// A step path rooted at the current drive is rooted on Windows too, where it
// carries no volume: filepath.IsAbs reports false for it there, and resolving it
// against the workflow would name a file that is not the one the step asked for.
func TestStepPathFromWorkflowLeavesRootedStepsAlone(t *testing.T) {
	for _, stepPath := range []string{"/opt/leaf.yaml", `\opt\leaf.yaml`} {
		t.Run(stepPath, func(t *testing.T) {
			require.Equal(t, stepPath, stepPathFromWorkflow("templates/workflows/a.yaml", stepPath))
		})
	}
}

// A workflow path rooted at the current drive carries no volume on Windows, so
// the catalog reads the workflow from the drive root but reads a path joined to
// it as relative, from the working directory. The step is left as written there,
// as it was before the workflow-relative fallback existed.
func TestStepPathFromWorkflowLeavesAStepOfARootedWorkflowAlone(t *testing.T) {
	const workflowPath = "/workflows/a.yaml"
	if filepath.IsAbs(workflowPath) {
		t.Skip("a rooted path carries a volume on this OS, so the case cannot arise")
	}

	require.Equal(t, "leaf.yaml", stepPathFromWorkflow(workflowPath, "leaf.yaml"))
}

// A workflow path from an FS-backed catalog names its file with slashes, and the
// joined path is resolved through the same catalog, so the separator stays a
// slash rather than becoming an OS separator on Windows.
func TestStepPathFromWorkflowKeepsCatalogSlashes(t *testing.T) {
	got := stepPathFromWorkflow("templates/workflows/a.yaml", "leaf.yaml")

	require.Equal(t, "templates/workflows/leaf.yaml", got)
	require.NotContains(t, got, `\`, "the catalog resolves slash-separated names")
}
