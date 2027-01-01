package jira

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestCVSSScoreOmittedWhenUnsetInClassification(t *testing.T) {
	event := &output.ResultEvent{
		Host: "example.com",
		Info: model.Info{
			Name:           "Finding without a CVSS score",
			SeverityHolder: severity.Holder{Severity: severity.High},
			Classification: &model.Classification{
				CVEID: stringslice.StringSlice{Value: []string{"CVE-2021-1234"}},
			},
		},
	}

	integration := &Integration{}
	ctx := buildTemplateContext(event)

	t.Run("template context leaves CVSSScore empty", func(t *testing.T) {
		require.Equal(t, "", ctx.CVSSScore)
		require.Equal(t, "CVE-2021-1234", ctx.CVEID)
	})

	t.Run("legacy $CVSSScore returns empty string", func(t *testing.T) {
		val, err := integration.evaluateCustomFieldValue("$CVSSScore", ctx, event)
		require.NoError(t, err)
		require.Equal(t, "", val)
	})

	t.Run("template {{.CVSSScore}} returns empty string", func(t *testing.T) {
		val, err := integration.evaluateCustomFieldValue("{{.CVSSScore}}", ctx, event)
		require.NoError(t, err)
		require.Equal(t, "", val)
	})

	t.Run("conditional {{if .CVSSScore}} is falsy", func(t *testing.T) {
		val, err := integration.evaluateCustomFieldValue("{{if .CVSSScore}}CVSS: {{.CVSSScore}}{{end}}", ctx, event)
		require.NoError(t, err)
		require.Equal(t, "", val)
	})

	t.Run("non-zero CVSSScore still formats to two decimals", func(t *testing.T) {
		scoredEvent := &output.ResultEvent{
			Host: "example.com",
			Info: model.Info{
				Name:           "Scored finding",
				SeverityHolder: severity.Holder{Severity: severity.Critical},
				Classification: &model.Classification{
					CVEID:     stringslice.StringSlice{Value: []string{"CVE-2021-1234"}},
					CVSSScore: 9.8,
				},
			},
		}
		scoredCtx := buildTemplateContext(scoredEvent)

		val, err := integration.evaluateCustomFieldValue("$CVSSScore", scoredCtx, scoredEvent)
		require.NoError(t, err)
		require.Equal(t, "9.80", val)

		val, err = integration.evaluateCustomFieldValue("{{.CVSSScore}}", scoredCtx, scoredEvent)
		require.NoError(t, err)
		require.Equal(t, "9.80", val)
	})
}
