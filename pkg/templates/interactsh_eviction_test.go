package templates

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestTemplateInteractshEvictionUnmarshal(t *testing.T) {
	t.Parallel()

	const raw = `
id: example-oast
info:
  name: example
  author: pdteam
  severity: info
interactsh-eviction: 300
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var template Template
	require.NoError(t, yaml.Unmarshal([]byte(raw), &template))
	require.Equal(t, 300, template.InteractshEviction)

	parsed, err := parseTemplateNoVerify([]byte(raw), detectTemplateFormat([]byte(raw)), &protocols.ExecutorOptions{Options: types.DefaultOptions()}, false)
	require.NoError(t, err)
	require.Equal(t, 300, parsed.Options.InteractshEviction)
	require.Equal(t, 300*time.Second, parsed.Options.InteractshEvictionDuration())
}

func TestTemplateInteractshEvictionRejectsNegativeValue(t *testing.T) {
	t.Parallel()

	_, err := prepareTemplate(&Template{InteractshEviction: -1}, nil)
	require.EqualError(t, err, "interactsh-eviction cannot be negative")
}

func TestTemplateInteractshEvictionRejectsOverflow(t *testing.T) {
	t.Parallel()

	if strconv.IntSize < 64 {
		t.Skip("int cannot hold a value above the limit")
	}
	_, err := prepareTemplate(&Template{InteractshEviction: int(interactsh.MaxEvictionSeconds) + 1}, nil)
	require.ErrorContains(t, err, "interactsh-eviction cannot be greater than")
}

func TestTemplateInteractshEvictionSurvivesCompiledCacheHit(t *testing.T) {
	const raw = `id: cached-oast
info:
  name: cached oast
  author: pdteam
  severity: info
interactsh-eviction: 300
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	templatePath := filepath.Join(t.TempDir(), "cached-oast.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(raw), 0o600))

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "template-interactsh-eviction-cache"
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	execOptions := &protocols.ExecutorOptions{
		Options: options,
		Catalog: disk.NewCatalog(t.TempDir()),
		Parser:  NewParser(),
	}
	first, err := Parse(templatePath, nil, execOptions)
	require.NoError(t, err)
	require.Equal(t, 5*time.Minute, first.Options.InteractshEvictionDuration())

	second, err := Parse(templatePath, nil, execOptions)
	require.NoError(t, err)
	require.Equal(t, 5*time.Minute, second.Options.InteractshEvictionDuration())
}
