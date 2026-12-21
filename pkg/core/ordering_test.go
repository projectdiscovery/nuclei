package core

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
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

// orderingExecuter is the executer of a compiled template, as a workflow
// holds it for a root template.
type orderingExecuter struct {
	options  *protocols.ExecutorOptions
	requests int
}

func (e *orderingExecuter) Compile() error                          { return nil }
func (e *orderingExecuter) Requests() int                           { return e.requests }
func (e *orderingExecuter) Execute(*scan.ScanContext) (bool, error) { return false, nil }
func (e *orderingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}
func (e *orderingExecuter) TemplateOptions() *protocols.ExecutorOptions { return e.options }

// orderingRoot is a workflow root step that always runs template.
func orderingRoot(template *templates.Template) *workflows.WorkflowTemplate {
	executer := &orderingExecuter{
		options:  &protocols.ExecutorOptions{TemplatePath: template.Path, TemplateInfo: template.Info},
		requests: template.TotalRequests,
	}
	return &workflows.WorkflowTemplate{
		Template:  template.Path,
		Executers: []*workflows.ProtocolExecuterPair{{Executer: executer}},
	}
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
		{"directories above the templates are ignored", orderingTemplate("/tmp/fuzzing/nuclei-templates/http/technologies/nginx.yaml", severity.Info, 1, "tech"), tierTech},
		{"cves above the protocol directory are ignored", orderingTemplate("/home/cves/nuclei-templates/http/exposed-panels/x-panel.yaml", severity.Info, 1), tierPanel},
		{"dast is a protocol directory and a tier", orderingTemplate("dast/cves/2021/CVE-2021-4.yaml", severity.High, 1), tierIntrusive},
		{"without a protocol directory only the parent counts", orderingTemplate("/tmp/fuzzing/custom/cves/CVE-2021-5.yaml", severity.High, 1), tierCVE},
		{"without a protocol directory an ancestor does not count", orderingTemplate("/tmp/cves/custom/check.yaml", severity.High, 1), tierVuln},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tierNames[tt.want], tierNames[placementOf(tt.template).tier])
		})
	}

	t.Run("workflow", func(t *testing.T) {
		workflow := orderingTemplate("workflows/wordpress-workflow.yaml", severity.Info, 0)
		workflow.Workflows = []*workflows.WorkflowTemplate{{Template: "http/technologies/wordpress-detect.yaml"}}
		require.Equal(t, tierNames[tierRecon], tierNames[placementOf(workflow).tier])
	})

	t.Run("workflow roots", func(t *testing.T) {
		tests := []struct {
			name  string
			tags  []string
			roots []*workflows.WorkflowTemplate
			want  int
		}{
			{"unclassified tags run with recon", []string{"wordpress"}, nil, tierRecon},
			{"own cve tag", []string{"cve"}, nil, tierCVE},
			{"tech root", nil, []*workflows.WorkflowTemplate{
				orderingRoot(orderingTemplate("http/technologies/wordpress-detect.yaml", severity.Info, 1, "tech")),
			}, tierRecon},
			{"unclassified root", nil, []*workflows.WorkflowTemplate{
				orderingRoot(orderingTemplate("/custom/check.yaml", severity.Info, 1)),
			}, tierRecon},
			{"cve root", nil, []*workflows.WorkflowTemplate{
				orderingRoot(orderingTemplate("http/technologies/wordpress-detect.yaml", severity.Info, 1, "tech")),
				orderingRoot(orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.Critical, 1, "cve")),
			}, tierCVE},
			{"noisy tech root", nil, []*workflows.WorkflowTemplate{
				orderingRoot(orderingTemplate("http/technologies/graphql-detect.yaml", severity.Info, 124, "tech")),
			}, tierVuln},
			{"clustered cve root", nil, []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{Executer: orderingCluster(
					orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve"),
					orderingTemplate("http/cves/2021/CVE-2021-2.yaml", severity.High, 1, "cve"),
				).Executer}},
			}}, tierCVE},
			{"conditional cve subtemplate", nil, []*workflows.WorkflowTemplate{{
				Executers: orderingRoot(orderingTemplate("http/technologies/wordpress-detect.yaml", severity.Info, 1, "tech")).Executers,
				Subtemplates: []*workflows.WorkflowTemplate{
					orderingRoot(orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.Critical, 1, "cve")),
				},
				Matchers: []*workflows.Matcher{{Subtemplates: []*workflows.WorkflowTemplate{
					orderingRoot(orderingTemplate("http/cves/2021/CVE-2021-2.yaml", severity.Critical, 1, "cve")),
				}}},
			}}, tierRecon},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				workflow := orderingTemplate("workflows/wordpress-workflow.yaml", severity.Info, 0, tt.tags...)
				workflow.Workflows = append([]*workflows.WorkflowTemplate{{Template: "http/technologies/wordpress-detect.yaml"}}, tt.roots...)
				require.Equal(t, tierNames[tt.want], tierNames[placementOf(workflow).tier])
			})
		}
	})

	t.Run("cluster with too many requests is not promoted", func(t *testing.T) {
		cluster := orderingCluster(
			orderingTemplate("http/technologies/a-detect.yaml", severity.Info, 51, "tech"),
			orderingTemplate("http/technologies/b-detect.yaml", severity.Info, 51, "tech"),
		)
		cluster.TotalRequests = 51
		require.Equal(t, tierNames[tierVuln], tierNames[placementOf(cluster).tier])

		panel := orderingTemplate("http/exposed-panels/x-panel.yaml", severity.Info, 1, "panel")
		ordered, _ := orderTemplates([]*templates.Template{cluster, panel})
		require.Equal(t, []*templates.Template{panel, cluster}, ordered, "the one-request panel runs before the 51-request cluster")
	})

	t.Run("workflow tier inspects CompiledWorkflow roots", func(t *testing.T) {
		wf := orderingTemplate("workflows/compiled-cve.yaml", severity.Info, 0)
		wf.Workflows = []*workflows.WorkflowTemplate{{Template: "http/cves/2021/CVE-2021-1.yaml"}}
		wf.CompiledWorkflow = &workflows.Workflow{
			Workflows: []*workflows.WorkflowTemplate{
				orderingRoot(orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.Critical, 1, "cve")),
			},
		}
		require.Equal(t, tierNames[tierCVE], tierNames[placementOf(wf).tier])
	})

	t.Run("cluster skips unclassified members", func(t *testing.T) {
		cve := func() *templates.Template {
			return orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve")
		}
		unclassified := func() *templates.Template {
			return orderingTemplate("/custom/check.yaml", severity.High, 1)
		}
		require.Equal(t, tierNames[tierCVE], tierNames[placementOf(orderingCluster(cve(), unclassified())).tier])
		require.Equal(t, tierNames[tierCVE], tierNames[placementOf(orderingCluster(unclassified(), cve())).tier])
		require.Equal(t, tierNames[tierVuln], tierNames[placementOf(orderingCluster(unclassified(), unclassified())).tier])
	})

	t.Run("cluster with a quiet member runs first", func(t *testing.T) {
		cluster := orderingCluster(
			orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve"),
			orderingTemplate("http/exposed-panels/x-panel.yaml", severity.Info, 1, "panel"),
		)
		require.Equal(t, tierNames[tierCluster], tierNames[placementOf(cluster).tier])
	})

	// NewClusterExecuter skips members without compiled operators, so a
	// cluster can have none; it must still land in a tier.
	t.Run("cluster without operators", func(t *testing.T) {
		first := orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve")
		second := orderingTemplate("http/cves/2021/CVE-2021-2.yaml", severity.High, 1, "cve")
		for _, member := range []*templates.Template{first, second} {
			member.RequestsHTTP = []*http.Request{{}}
		}
		executer := templates.NewClusterExecuter([]*templates.Template{first, second}, &protocols.ExecutorOptions{})
		cluster := &templates.Template{ID: "cluster-empty", RequestsHTTP: first.RequestsHTTP, Executer: executer, TotalRequests: 1}
		require.Equal(t, tierNames[tierVuln], tierNames[placementOf(cluster).tier])
		require.NotPanics(t, func() { orderTemplates([]*templates.Template{cluster}) })
	})

	t.Run("cluster of cves stays with the cves", func(t *testing.T) {
		cluster := orderingCluster(
			orderingTemplate("http/cves/2021/CVE-2021-1.yaml", severity.High, 1, "cve"),
			orderingTemplate("http/cves/2021/CVE-2021-2.yaml", severity.High, 1, "cve"),
		)
		require.Equal(t, tierNames[tierCVE], tierNames[placementOf(cluster).tier])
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

// A cluster template has no info of its own, so clusters in a tier are
// ordered by the most severe member.
func TestOrderTemplatesClusterSeverity(t *testing.T) {
	low := orderingCluster(
		orderingTemplate("http/cves/2019/CVE-2019-1.yaml", severity.Low, 1, "cve"),
		orderingTemplate("http/cves/2019/CVE-2019-2.yaml", severity.Low, 1, "cve"),
	)
	critical := orderingCluster(
		orderingTemplate("http/cves/2024/CVE-2024-1.yaml", severity.Low, 1, "cve"),
		orderingTemplate("http/cves/2024/CVE-2024-2.yaml", severity.Critical, 1, "cve"),
	)
	ordered, counts := orderTemplates([]*templates.Template{low, critical})
	require.Equal(t, []*templates.Template{critical, low}, ordered, "the cluster with a critical member runs first despite its later path")
	require.Equal(t, 2, counts[tierCVE])
}
