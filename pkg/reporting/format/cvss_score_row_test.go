package format

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/stretchr/testify/require"
)

// A template can carry a CVE id without a CVSS score. Printing "0.00" for it
// states a score the template never gave, and 0.0 is a real CVSS value, so the
// row has to be left out, as the csv and sarif exporters already do.
func TestCreateTemplateInfoTableOmitsScoreWhenTemplateHasNone(t *testing.T) {
	unscored := CreateTemplateInfoTable(&model.Info{
		Name: "n",
		Classification: &model.Classification{
			CVEID: stringslice.StringSlice{Value: []string{"CVE-2021-1234"}},
		},
	}, &util.MarkdownFormatter{})
	require.Contains(t, unscored, "CVE-ID")
	require.NotContains(t, unscored, "CVSS-Score")
	require.NotContains(t, unscored, "0.00")

	scored := CreateTemplateInfoTable(&model.Info{
		Name: "n",
		Classification: &model.Classification{
			CVEID:       stringslice.StringSlice{Value: []string{"CVE-2021-1234"}},
			CVSSMetrics: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CVSSScore:   9.8,
		},
	}, &util.MarkdownFormatter{})
	require.Contains(t, scored, "| CVSS-Score | 9.80 |")
}
