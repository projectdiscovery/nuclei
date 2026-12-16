package nuclei

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestEngineOwnedParserHonoursNoStrictSyntax(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "lax-syntax.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: sdk-lax-syntax

info:
  name: SDK lax syntax
  author: pdteam
  severity: info

unknown-field: accepted-only-in-lax-mode

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	opts := types.DefaultOptions()
	opts.Templates = []string{templatePath}
	opts.NoStrictSyntax = true

	engine, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithOptions(opts))
	require.NoError(t, err)
	t.Cleanup(engine.Close)

	require.NoError(t, engine.LoadAllTemplates())
	require.Len(t, engine.GetTemplates(), 1)
	require.Equal(t, "sdk-lax-syntax", engine.GetTemplates()[0].ID)
}
