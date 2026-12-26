package code

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
)

// TestSandboxRequiresImageAndWorkingDir pins the validation of a declared
// sandbox.
//
// gozero's docker sandbox needs both an image and a working directory, but
// useSandbox() only asks for the image, so a request that declares a sandbox
// without one compiled fine and then ran its source directly on the host: the
// isolation the template asked for was silently dropped instead of refused.
func TestSandboxRequiresImageAndWorkingDir(t *testing.T) {
	tests := []struct {
		name    string
		sandbox *Sandbox
		wantErr string
	}{
		{name: "no sandbox", sandbox: nil},
		{name: "complete sandbox", sandbox: &Sandbox{WorkingDir: "/tmp", Image: "python:3"}},
		{name: "no image", sandbox: &Sandbox{WorkingDir: "/tmp"}, wantErr: "sandbox.image is required"},
		{name: "no working directory", sandbox: &Sandbox{Image: "python:3"}, wantErr: "sandbox.working-dir is required"},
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
