package filter

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
)

// TestNewPathFilterReportsAnUnresolvedPath pins that a -include-templates or
// -exclude-templates path the catalog cannot resolve is reported instead of
// dropped. The workflow loader builds this filter, so a typo there used to leave
// the exclusion unapplied, or the explicit include empty, without a word.
func TestNewPathFilterReportsAnUnresolvedPath(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.yaml")
	catalog := disk.NewCatalog(dir)

	for _, config := range []*PathFilterConfig{
		{ExcludedTemplates: []string{missing}},
		{IncludedTemplates: []string{missing}},
	} {
		_, err := NewPathFilter(config, catalog)
		if err == nil {
			t.Fatalf("a path that does not exist was accepted: %+v", config)
		}
		if !strings.Contains(err.Error(), missing) {
			t.Fatalf("the error does not name the path: %v", err)
		}
	}

	if _, err := NewPathFilter(&PathFilterConfig{}, catalog); err != nil {
		t.Fatalf("an empty config reported an error: %v", err)
	}
}
