package code

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
)

// TestSandboxRequiresImage pins the validation of a declared sandbox: it must
// name an image, and working-dir is optional because the sandbox ignores it.
func TestSandboxRequiresImage(t *testing.T) {
	tests := []struct {
		name    string
		sandbox *Sandbox
		wantErr string
	}{
		{name: "no sandbox", sandbox: nil},
		{name: "complete sandbox", sandbox: &Sandbox{WorkingDir: "/tmp", Image: "python:3"}},
		{name: "no image", sandbox: &Sandbox{WorkingDir: "/tmp"}, wantErr: "sandbox.image is required"},
		{name: "no working directory", sandbox: &Sandbox{Image: "python:3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.EnableCodeTemplates = true
			testutils.Init(options)
			t.Cleanup(func() {
				testutils.Cleanup(options)
			})

			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "code-sandbox"})
			executerOpts.Verified = true

			request := &Request{
				Engine:  []string{"sh"},
				Source:  "echo hi",
				Sandbox: tt.sandbox,
			}
			err := request.Compile(executerOpts)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}
