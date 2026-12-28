package index_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// TestIndexFilterAgreesWithParseTimeFilter is a parity matrix: every filter
// dimension the metadata index implements is answered by the index filter and by
// the parse-time tag filter for the same template, and the two answers must
// agree. A disagreement is a template a scan runs but the index drops (or the
// other way round), which is invisible unless something compares them.
func TestIndexFilterAgreesWithParseTimeFilter(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("could not write %s: %v", name, err)
		}
		return path
	}

	paths := []string{
		write("t-http.yaml", `id: t-http
info:
  name: t-http
  author: pdteam
  severity: critical
  tags: cve,rce
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`),
		write("t-info.yaml", `id: t-info
info:
  name: t-info
  author: other
  severity: info
  tags: exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`),
		write("t-base-only.yaml", `id: t-base-only
info:
  name: t-base-only
  author: pdteam
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`),
		write("t-dns.yaml", `id: t-dns
info:
  name: t-dns
  author: pdteam
  severity: medium
dns:
  - name: "{{FQDN}}"
    type: A
`),
	}

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Parser = templates.NewParser()
	executerOpts.Catalog = disk.NewCatalog(dir)

	parsed := make([]*templates.Template, 0, len(paths))
	for _, path := range paths {
		tpl, err := templates.Parse(path, nil, executerOpts)
		if err != nil {
			t.Fatalf("could not parse %s: %v", path, err)
		}
		parsed = append(parsed, tpl)
	}

	type spec struct {
		name        string
		tagConfig   *templates.TagFilterConfig
		indexFilter *index.Filter
	}
	specs := []spec{
		{"-severity critical",
			&templates.TagFilterConfig{Severities: severity.Severities{severity.Critical}},
			&index.Filter{Severities: []severity.Severity{severity.Critical}}},
		{"-es critical",
			&templates.TagFilterConfig{ExcludeSeverities: severity.Severities{severity.Critical}},
			&index.Filter{ExcludeSeverities: []severity.Severity{severity.Critical}}},
		{"-tags cve",
			&templates.TagFilterConfig{Tags: []string{"cve"}},
			&index.Filter{Tags: []string{"cve"}}},
		{"-etags cve",
			&templates.TagFilterConfig{ExcludeTags: []string{"cve"}},
			&index.Filter{ExcludeTags: []string{"cve"}}},
		{"-etags cve -itags cve",
			&templates.TagFilterConfig{ExcludeTags: []string{"cve"}, IncludeTags: []string{"cve"}},
			&index.Filter{ExcludeTags: []string{"cve"}, IncludeTags: []string{"cve"}}},
		{"-author pdteam",
			&templates.TagFilterConfig{Authors: []string{"pdteam"}},
			&index.Filter{Authors: []string{"pdteam"}}},
		{"-type http",
			&templates.TagFilterConfig{Protocols: types.ProtocolTypes{types.HTTPProtocol}},
			&index.Filter{ProtocolTypes: []types.ProtocolType{types.HTTPProtocol}}},
		{"-etype http",
			&templates.TagFilterConfig{ExcludeProtocols: types.ProtocolTypes{types.HTTPProtocol}},
			&index.Filter{ExcludeProtocolTypes: []types.ProtocolType{types.HTTPProtocol}}},
		{"-type offline-http",
			&templates.TagFilterConfig{Protocols: types.ProtocolTypes{types.OfflineHTTPProtocol}},
			&index.Filter{ProtocolTypes: []types.ProtocolType{types.OfflineHTTPProtocol}}},
		{"-id t-http",
			&templates.TagFilterConfig{IncludeIds: []string{"t-http"}},
			&index.Filter{IDs: []string{"t-http"}}},
		{"-eid t-http",
			&templates.TagFilterConfig{ExcludeIds: []string{"t-http"}},
			&index.Filter{ExcludeIDs: []string{"t-http"}}},
	}

	disagreements := 0
	for _, s := range specs {
		tagFilter, err := templates.NewTagFilter(s.tagConfig)
		if err != nil {
			t.Fatalf("%s: could not build the tag filter: %v", s.name, err)
		}
		for _, tpl := range parsed {
			tagPass, _ := tagFilter.Match(tpl, nil)
			metadata := index.NewMetadataFromTemplate(tpl.Path, tpl)
			indexPass := s.indexFilter.Matches(metadata)
			if tagPass != indexPass {
				disagreements++
				t.Errorf("%s on %s: parse-time filter %v, index filter %v (metadata severity=%q type=%q tags=%v)",
					s.name, tpl.ID, tagPass, indexPass, metadata.Severity, metadata.ProtocolType, metadata.Tags)
			}
		}
	}
	if disagreements > 0 {
		t.Fatalf("%d of %d filter/template pairs disagree", disagreements, len(specs)*len(parsed))
	}
}
