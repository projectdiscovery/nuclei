package file

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

// A scan with archive: false reads every file as it is. Identification matches
// archive formats by substring in the name, so a plain file called
// "notes.zip.txt" or "multi-user.target" was handed to an extractor that could
// not unpack it, and its contents were never scanned.
func TestArchiveOffScansAFileWhoseNameLooksLikeAnArchive(t *testing.T) {
	const token = "SECRET_TOKEN_VALUE"
	for _, name := range []string{"notes.zip.txt", "multi-user.target", "app.bridge.yaml", "data.rare.json"} {
		t.Run(name, func(t *testing.T) {
			options := testutils.DefaultOptions
			testutils.Init(options)
			templateID := "archive-off"
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   templateID,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "archive off"},
			})

			request := &Request{
				ID:         templateID,
				MaxSize:    "1Gb",
				Extensions: []string{"all"},
				Archive:    false,
				Operators: operators.Operators{
					Matchers: []*matchers.Matcher{{
						Name:  "token",
						Part:  "raw",
						Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
						Words: []string{token},
					}},
				},
				options: executerOpts,
			}
			require.Nil(t, request.Compile(executerOpts), "could not compile file request")

			tempDir, err := os.MkdirTemp("", "archive-off-*")
			require.Nil(t, err, "could not create temporary directory")
			defer func() { _ = os.RemoveAll(tempDir) }()
			require.Nil(t, os.WriteFile(filepath.Join(tempDir, name), []byte(token+"\n"), permissionutil.TempFilePermission))

			var finalEvent *output.InternalWrappedEvent
			err = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), tempDir), make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
				finalEvent = event
			})
			require.Nil(t, err, "could not execute file request")
			require.NotNil(t, finalEvent, "the file was not scanned")
			require.Len(t, finalEvent.Results, 1, "the plain file was not scanned as it is")
			require.Equal(t, "token", finalEvent.Results[0].MatcherName)
		})
	}
}
