package core

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

// orderingTemplate is a template with the fields tiered ordering reads.
func orderingTemplate(path string, sev severity.Severity, requests int, tags ...string) *templates.Template {
	return &templates.Template{
		ID:            path,
		Path:          path,
		TotalRequests: requests,
		Info: model.Info{
			Tags:           stringslice.StringSlice{Value: tags},
			SeverityHolder: severity.Holder{Severity: sev},
		},
	}
}

// orderingCluster clusters members the way ClusterTemplates does.
func orderingCluster(members ...*templates.Template) *templates.Template {
	for _, member := range members {
		member.RequestsHTTP = []*http.Request{{CompiledOperators: &operators.Operators{}}}
	}
	executer := templates.NewClusterExecuter(members, &protocols.ExecutorOptions{})
	return &templates.Template{ID: "cluster-" + members[0].ID, RequestsHTTP: members[0].RequestsHTTP, Executer: executer, TotalRequests: 1}
}

func TestTierOf(t *testing.T) {
	tests := []struct {
		name     string
		template *templates.Template
		want     int
	}{
		{"tech by path", orderingTemplate("http/technologies/nginx-version.yaml", severity.Info, 1), tierTech},
		{"tech by tag outside the tree", orderingTemplate("/custom/detect.yaml", severity.Info, 1, "tech"), tierTech},
		{"panel", orderingTemplate("http/exposed-panels/grafana-panel.yaml", severity.Info, 1, "panel", "grafana"), tierPanel},
		{"misconfiguration", orderingTemplate("http/misconfiguration/aem/aem-debug.yaml", severity.Medium, 2), tierRecon},
		{"default login", orderingTemplate("http/default-logins/tomcat/tomcat-default-login.yaml", severity.High, 3, "default-login"), tierDefaultLogin},
		{"vulnerability", orderingTemplate("http/vulnerabilities/wordpress/wp-xss.yaml", severity.Medium, 1), tierVuln},
		{"cve", orderingTemplate("http/cves/2021/CVE-2021-44228.yaml", severity.Critical, 1, "cve"), tierCVE},
		{"cve under another protocol", orderingTemplate("network/cves/2020/CVE-2020-1938.yaml", severity.Critical, 1), tierCVE},
		{"noisier tag wins over tech", orderingTemplate("http/cves/2022/CVE-2022-1.yaml", severity.High, 1, "cve", "tech"), tierCVE},
		{"noisier path wins over panel tag", orderingTemplate("http/vulnerabilities/x/panel-rce.yaml", severity.High, 1, "panel"), tierVuln},
		{"intrusive cve", orderingTemplate("http/cves/2023/CVE-2023-2.yaml", severity.Critical, 1, "cve", "intrusive"), tierIntrusive},
		{"tags match case-insensitively", orderingTemplate("/custom/x.yaml", severity.High, 1, "CVE"), tierCVE},
		{"unclassified", orderingTemplate("/custom/check.yaml", severity.High, 1), tierVuln},
		{"many requests demote a tech template", orderingTemplate("http/technologies/graphql-detect.yaml", severity.Info, 124, "tech"), tierVuln},
		{"many requests keep a cve a cve", orderingTemplate("http/cves/2024/CVE-2024-3.yaml", severity.High, 200, "cve"), tierCVE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tierNames[tt.want], tierNames[tierOf(tt.template)])
		})
	}

	t.Run("workflow", func(t *testing.T) {
		workflow := orderingTemplate("workflows/wordpress-workflow.yaml", severity.Info, 0)
		workflow.Workflows = []*workflows.WorkflowTemplate{{Template: "http/technologies/wordpress-detect.yaml"}}
		require.Equal(t, tierNames[tierRecon], tierNames[tierOf(workflow)])
	})

	t.Run("cluster with a quiet member runs first", func(t *testing.T) {
		cluster := orderingCluster(
			orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve"),
			orderingTemplate("http/exposed-panels/x-panel.yaml", severity.Info, 1, "panel"),
		)
		require.Equal(t, tierNames[tierCluster], tierNames[tierOf(cluster)])
	})

	t.Run("cluster of cves stays with the cves", func(t *testing.T) {
		cluster := orderingCluster(
			orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve"),
			orderingTemplate("http/cves/2021/CVE-2021-2.yaml", severity.High, 1, "cve"),
		)
		require.Equal(t, tierNames[tierCVE], tierNames[tierOf(cluster)])
	})
}

func TestOrderTemplates(t *testing.T) {
	cveLow := orderingTemplate("http/cves/2020/CVE-2020-1.yaml", severity.Low, 1, "cve")
	cveCritical := orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.Critical, 1, "cve")
	cveCriticalEarlier := orderingTemplate("http/cves/2019/CVE-2019-1.yaml", severity.Critical, 1, "cve")
	login := orderingTemplate("http/default-logins/x-default-login.yaml", severity.High, 2, "default-login")
	panel := orderingTemplate("http/exposed-panels/b-panel.yaml", severity.Info, 1, "panel")
	tech := orderingTemplate("http/technologies/a-detect.yaml", severity.Info, 1, "tech")
	intrusive := orderingTemplate("http/vulnerabilities/x/dos.yaml", severity.High, 1, "dos")
	cluster := orderingCluster(
		orderingTemplate("http/technologies/z-detect.yaml", severity.Info, 1, "tech"),
		orderingTemplate("http/exposed-panels/z-panel.yaml", severity.Info, 1, "panel"),
	)

	// path order, as the loader produces it, with the cluster appended last
	list := []*templates.Template{cveLow, cveCritical, cveCriticalEarlier, login, panel, tech, intrusive, cluster}
	before := append([]*templates.Template(nil), list...)

	ordered, counts := orderTemplates(list)

	require.Equal(t, []*templates.Template{cluster, tech, panel, login, cveCriticalEarlier, cveCritical, cveLow, intrusive}, ordered,
		"tiers run in order, the most severe first within a tier and then by path")
	require.Equal(t, before, list, "the caller's list is left as it was")
	require.Equal(t, [tierCount]int{1, 1, 1, 0, 1, 0, 3, 1}, counts)
	require.Equal(t, "clusters=1 tech=1 panels=1 recon=0 default-logins=1 vulns=0 cves=3 intrusive=1", tierSummary(counts))

	again, _ := orderTemplates([]*templates.Template{cluster, intrusive, tech, cveLow, panel, cveCritical, login, cveCriticalEarlier})
	require.Equal(t, ordered, again, "the order does not depend on the input order")
}
