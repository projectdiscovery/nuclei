package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/stretchr/testify/require"
)

func TestParseTemplateRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unknown-field.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`id: tmc-unknown-field
info:
  name: TMC unknown field
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    bogus_field: typo
    matchers:
      - type: word
        words:
          - HTTP
`), 0o600))

	_, err := parseTemplate(disk.NewCatalog(dir), path)
	require.ErrorContains(t, err, "bogus_field")
}
