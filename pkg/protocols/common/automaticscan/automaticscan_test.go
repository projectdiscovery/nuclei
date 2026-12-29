package automaticscan

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpproto "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestNormalizeAppName(t *testing.T) {
	appName := normalizeAppName("JBoss")
	require.Equal(t, "jboss", appName, "could not get normalized name")

	appName = normalizeAppName("JBoss:2.3.5")
	require.Equal(t, "jboss", appName, "could not get normalized name")
}

// countingExecuter counts the runs of a detection template.
type countingExecuter struct {
	runs atomic.Int32
}

func (c *countingExecuter) Compile() error { return nil }
func (c *countingExecuter) Requests() int  { return 1 }
func (c *countingExecuter) Execute(*scan.ScanContext) (bool, error) {
	c.runs.Add(1)

	return false, nil
}
func (c *countingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	c.runs.Add(1)

	return nil, nil
}

// A -c or -bs below 1 must not make the service fail or dereference a nil
// pool; it runs one task at a time.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults
func TestServiceRunsWithConcurrencyBelowOne(t *testing.T) {
	for _, value := range []int{0, -1} {
		t.Run("-c="+strconv.Itoa(value), func(t *testing.T) {
			executer := &countingExecuter{}
			service := &Service{
				opts:          &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: value}},
				techTemplates: []*templates.Template{{ID: "tech-detect", Executer: executer}},
			}

			input := contextargs.NewMetaInput()
			input.Input = "http://127.0.0.1"

			require.NotPanics(t, func() { service.getTagsUsingDetectionTemplates(t.Context(), input) })
			require.EqualValues(t, 1, executer.runs.Load(), "the detection template runs once")
		})

		t.Run("-bs="+strconv.Itoa(value), func(t *testing.T) {
			service := &Service{
				opts:   &protocols.ExecutorOptions{Options: &types.Options{BulkSize: value}},
				target: provider.NewSimpleInputProvider(),
			}

			require.NoError(t, service.Execute(t.Context()))
		})
	}
}

// A detection template reports the product it found as a matcher name. That name
// must be collected even when none of the template's tags name the product, and
// the tags that say nothing about the target must stay out.
func TestCollectTagsKeepsMatcherNames(t *testing.T) {
	template := &templates.Template{
		ID:   "wp-scan",
		Info: model.Info{Name: "wp scan", Tags: stringslice.StringSlice{Value: []string{"tech"}}},
	}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{MatcherName: "wordpress", Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{"wordpress": {"wordpress"}}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "wordpress", "the matcher name is the product the template found")
	require.NotContains(t, tags, "tech", "a protocol tag says nothing about the target")
}

// The tag that names the product the template is written for is kept.
func TestCollectTagsKeepsTheProductTag(t *testing.T) {
	template := &templates.Template{
		ID:   "wordpress-detect",
		Info: model.Info{Name: "WordPress Detect", Tags: stringslice.StringSlice{Value: []string{"wordpress", "tech", "detect"}}},
	}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "wordpress")
	require.NotContains(t, tags, "tech")
	require.NotContains(t, tags, "detect", "a role tag says nothing about the target")
}

// A detection that did not succeed keeps the names of the matchers that matched
// before another one failed; those names must not select templates.
func TestCollectTagsIgnoresAPartialResult(t *testing.T) {
	template := &templates.Template{ID: "wp-scan", Info: model.Info{Name: "wp scan"}}
	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: false, Matches: map[string][]string{"wordpress": {"wordpress"}}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Empty(t, tags, "a detection that failed selects nothing")
}

// A template that matches in several blocks reports one result per block, and
// the operator result only keeps the last block's names.
func TestCollectTagsKeepsEveryBlocksMatcherName(t *testing.T) {
	template := &templates.Template{ID: "multi-block-detect", Info: model.Info{Name: "multi block detect"}}
	event := &output.InternalWrappedEvent{
		Results: []*output.ResultEvent{
			{MatcherName: "wordpress", Info: template.Info},
			{MatcherName: "php", Info: template.Info},
		},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{"php": {"php"}}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "wordpress", "the first block's matcher name is kept")
	require.Contains(t, tags, "php")
}

// A clustered detection reports the cluster wrapper as the template it ran, so
// the product tag has to be read against the result's own template instead.
func TestCollectTagsUsesTheResultsTemplate(t *testing.T) {
	wrapper := &templates.Template{ID: "cluster-http", Info: model.Info{Name: ""}}
	resultInfo := model.Info{Name: "Apache Tomcat Detect", Tags: stringslice.StringSlice{Value: []string{"apache", "tomcat", "tech"}}}
	event := &output.InternalWrappedEvent{
		Results: []*output.ResultEvent{{
			TemplateID: "apache-tomcat-detect",
			Info:       resultInfo,
		}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, wrapper, tags)

	require.Contains(t, tags, "apache", "the result's template names the product")
	require.Contains(t, tags, "tomcat")
	require.NotContains(t, tags, "tech")
}

// The word match may only narrow what the substring test picked: a tag the
// lowercased id or name does not contain never selects templates.
func TestCollectTagsOnlyNarrows(t *testing.T) {
	cases := []struct {
		id, name string
		tags     []string
		want     string
		not      string
	}{
		{"CVE-2026-28318", "SolarWinds Serv-U - Denial of Service", []string{"cve", "solarwinds", "detect"}, "solarwinds", "cve"},
		{"wordpress-siteguard", "SiteGuard WP Plugin Detection", []string{"wordpress", "wp-plugin"}, "wordpress", "wp-plugin"},
	}
	for _, c := range cases {
		info := model.Info{Name: c.name, Tags: stringslice.StringSlice{Value: c.tags}}
		template := &templates.Template{ID: c.id, Info: info}
		event := &output.InternalWrappedEvent{
			Results:         []*output.ResultEvent{{TemplateID: c.id, Info: info}},
			OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
		}
		tags := map[string]struct{}{}
		collectTags(event, template, tags)

		require.Contains(t, tags, c.want)
		require.NotContains(t, tags, c.not, "dev never picked this tag for %s", c.id)
	}
}

// A tag names the product the template is for when it is one of the words the
// template's id or name is built from, not when it merely appears inside one.
func TestTagNamesTemplate(t *testing.T) {
	cases := []struct {
		id, name, tag string
		want          bool
	}{
		{"django-detect", "Django detect", "go", false},
		{"django-detect", "Django detect", "django", true},
		{"apache-tomcat-detect", "Apache Tomcat detect", "apache tomcat", true},
		{"apache-tomcat-detect", "Apache Tomcat detect", "tomcat", true},
		{"wordpress-detect", "WordPress Detect", "word", false},
		{"cve-2021-44228", "Log4j RCE", "log4j", true},
		{"default-apache2-page", "Default Apache2 Page", "apache", true},
		{"dell-idrac8-detect", "Dell iDRAC8 Detect", "idrac", true},
		{"springboot-whitelabel", "Whitelabel Error Page", "spring", true},
		{"monstracms-detect", "MonstraCMS Detect", "monstra", true},
		{"proftpd-server-detect", "ProFTPD Server Detect", "ftp", false},
		{"openai-plugin", "OpenAI Plugin", "ai", false},
		{"gotosocial-detect", "GoToSocial Detect", "go", false},
		{"x", "y", "", false},
	}
	for _, c := range cases {
		if got := tagNamesTemplate(c.id, c.name, c.tag); got != c.want {
			t.Errorf("tagNamesTemplate(%q, %q, %q)=%v want %v", c.id, c.name, c.tag, got, c.want)
		}
	}
}

// A detection that did not succeed reports a result of its own when
// -matcher-status is on, and that result must not select templates.
func TestCollectTagsIgnoresAResultOfAFailedDetection(t *testing.T) {
	template := &templates.Template{ID: "wp-scan", Info: model.Info{Name: "wp scan"}}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{MatcherName: "wordpress", Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: false, Matches: map[string][]string{"wordpress": {"wordpress"}}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Empty(t, tags, "a failed detection selects nothing, whatever its result carries")
}

// The loader compares a tag exactly against the lowercased tags of a compiled
// template, so a matcher name is lowercased too: "WordPress" would select
// nothing.
func TestCollectTagsLowersTheMatcherNames(t *testing.T) {
	template := &templates.Template{ID: "wp-scan", Info: model.Info{Name: "wp scan"}}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{MatcherName: "WordPress", Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{"WordPress": {"wordpress"}}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "wordpress")
	require.NotContains(t, tags, "WordPress")
}

// A protocol tag is a whole word of the template's own id, so the whole-word
// test keeps it: "http" would select every template written over http rather
// than the detected product.
func TestCollectTagsDropsTheTemplatesProtocol(t *testing.T) {
	template := &templates.Template{
		ID:           "tomcat-http-detect",
		Info:         model.Info{Name: "tomcat http detect", Tags: stringslice.StringSlice{Value: []string{"tomcat", "http", "detect"}}},
		RequestsHTTP: []*httpproto.Request{{}},
	}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "tomcat", "the product the template detects is kept")
	require.NotContains(t, tags, "http", "the protocol the template runs over says nothing about the target")
	require.NotContains(t, tags, "detect")
}

// A template that matches in one block and does not match in a later block
// reports one result per block, and the operator result belongs to the last
// one. A later block that does not match does not take back what an earlier
// block found.
func TestCollectTagsKeepsAnEarlierBlocksResult(t *testing.T) {
	template := &templates.Template{ID: "two-blocks-detect", Info: model.Info{Name: "two blocks detect"}}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{MatcherName: "wordpress", Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: false, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "wordpress", "the earlier block matched")
}

// A detection that did not succeed reports a result for the block that failed,
// and a block with extractors and no matchers names nothing. Its tags are not
// evidence that the target runs the product, so they are not collected.
func TestCollectTagsSkipsAnUnnamedResultOfAFailedDetection(t *testing.T) {
	template := &templates.Template{ID: "extract-only-detect", Info: model.Info{Name: "extract only detect", Tags: stringslice.StringSlice{Value: []string{"extract-only"}}}}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: false, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Empty(t, tags, "a block that named no matcher says nothing about the target")
}

// A network template is tagged "network" and a javascript one "js", so the
// protocol's alias is dropped as well as its canonical name. Type().String()
// reports the canonical name only.
func TestIsProtocolTagDropsTheProtocolAlias(t *testing.T) {
	require.True(t, isProtocolTag("tcp", "tcp"))
	require.True(t, isProtocolTag("network", "tcp"), "a network template is tagged network")
	require.True(t, isProtocolTag("javascript", "javascript"))
	require.True(t, isProtocolTag("js", "javascript"), "a javascript template is tagged js")
	require.False(t, isProtocolTag("js", "tcp"))
	require.False(t, isProtocolTag("network", "javascript"))
	require.False(t, isProtocolTag("acme", "tcp"), "a product tag is kept")
	require.False(t, isProtocolTag("network", ""), "a template with no protocol keeps its tags")
}

// Execute sets Matched from the matchers alone, so a detection with extractors
// and no matchers that extracted something reports Matched false. Its result
// is the hit, while a failed matcher block with extracted values counts for
// nothing.
func TestCollectTagsKeepsAnExtractorOnlyDetection(t *testing.T) {
	info := model.Info{Name: "WordPress Passive Detection", Tags: stringslice.StringSlice{Value: []string{"wordpress", "tech"}}}
	template := &templates.Template{ID: "wordpress-passive-detection", Info: info}
	cases := []struct {
		name string
		ops  *operators.Operators
		want bool
	}{
		{"extractors only", &operators.Operators{}, true},
		{"failed matcher block", &operators.Operators{Matchers: []*matchers.Matcher{{}}}, false},
	}
	for _, c := range cases {
		event := &output.InternalWrappedEvent{
			Results:         []*output.ResultEvent{{Info: info}},
			OperatorsResult: &operators.Result{Matched: false, Extracted: true, Operators: c.ops},
		}
		tags := map[string]struct{}{}
		collectTags(event, template, tags)
		if c.want {
			require.Contains(t, tags, "wordpress", c.name)
		} else {
			require.Empty(t, tags, c.name)
		}
	}
}

// The tag a template carries is compared by words, not by bytes, so the case of
// the template's own id does not decide it.
func TestCollectTagsMatchesATagTheIDCarriesInCapitals(t *testing.T) {
	template := &templates.Template{
		ID:   "Acme-Detect",
		Info: model.Info{Name: "Detector", Tags: stringslice.StringSlice{Value: []string{"acme"}}},
	}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "acme", "the id names the product, whatever its case")
}

// The severity a result reports is one of the template's tags, and it says what
// the finding is, not what the target runs: "info" is a whole word of
// "acme-info-detect", so the word test keeps it unless the severity is dropped
// first, and it would select every template of that severity.
func TestCollectTagsDropsTheSeverityTag(t *testing.T) {
	template := &templates.Template{
		ID: "acme-info-detect",
		Info: model.Info{
			Name:           "acme info detect",
			SeverityHolder: severity.Holder{Severity: severity.Info},
			Tags:           stringslice.StringSlice{Value: []string{"acme", "info", "detect"}},
		},
	}
	event := &output.InternalWrappedEvent{
		Results:         []*output.ResultEvent{{Info: template.Info}},
		OperatorsResult: &operators.Result{Matched: true, Matches: map[string][]string{}},
	}
	tags := map[string]struct{}{}
	collectTags(event, template, tags)

	require.Contains(t, tags, "acme")
	require.NotContains(t, tags, "info", "the severity the result reports says nothing about the target")
}
