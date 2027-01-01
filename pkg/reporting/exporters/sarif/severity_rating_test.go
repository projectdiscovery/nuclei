package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	upstream "github.com/projectdiscovery/sarif"
	"github.com/stretchr/testify/require"
)

// A template with no severity is reported as "unknown". GitHub reads a
// security-severity above 9.0 as critical, so the fallback rated an unrated
// finding as the most severe one.
func TestGetSeverityUnknownIsNotCritical(t *testing.T) {
	exp, err := New(&Options{File: "x.sarif"})
	require.NoError(t, err)

	for _, sev := range []string{"unknown", ""} {
		level, score := exp.getSeverity(sev)
		require.Equal(t, upstream.None, level, "sev=%q", sev)
		require.Equal(t, "0.0", score, "sev=%q", sev)
	}
}

// security-severity is defined over 0.0-10.0. A template that sets a cvss score
// outside that range used to be written as-is, and code scanning ignores the
// value it cannot read, so the finding lost its rating without a word.
func TestExportKeepsSecuritySeverityInRange(t *testing.T) {
	for _, tc := range []struct {
		name string
		cvss float64
		sev  severity.Severity
		want string
	}{
		{"out of range high", 12.5, severity.High, `"security-severity":"10.0"`},
		{"in range", 9.8, severity.High, `"security-severity":"9.8"`},
		{"top of range", 10, severity.Critical, `"security-severity":"10.0"`},
		{"no cvss falls back to severity", 0, severity.High, `"security-severity":"8"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "report.sarif")
			exp, err := New(&Options{File: out})
			require.NoError(t, err)

			event := makeEvent()
			event.Info.SeverityHolder = severity.Holder{Severity: tc.sev}
			event.Info.Classification = &model.Classification{CVSSScore: tc.cvss}
			require.NoError(t, exp.Export(event))

			bin, err := json.Marshal(exp.rules)
			require.NoError(t, err)
			require.Contains(t, string(bin), tc.want)
			require.NoError(t, exp.Close())
		})
	}
}

// An event with no severity at all is written as unrated, not as critical.
func TestExportUnknownSeverityIsUnrated(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	event := makeEvent()
	event.Info.SeverityHolder = severity.Holder{Severity: severity.Unknown}
	event.Info.Classification = nil
	require.NoError(t, exp.Export(event))
	require.NoError(t, exp.Close())

	bin, err := os.ReadFile(out)
	require.NoError(t, err)
	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log))
	require.Len(t, log.Runs, 1)
	require.Len(t, log.Runs[0].Result, 1)
	require.Equal(t, upstream.None, log.Runs[0].Result[0].Level)

	props, err := json.Marshal(log.Runs[0].Tool.Driver.Rules[0].Properties)
	require.NoError(t, err)
	require.Contains(t, string(props), `"security-severity":"0.0"`)
}
