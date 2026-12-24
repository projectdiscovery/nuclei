package sarif

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	upstream "github.com/projectdiscovery/sarif"
	"github.com/stretchr/testify/require"
)

// makeEvent returns a fully populated ResultEvent suitable for the integration tests.
func makeEvent() *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID:       "test-template",
		TemplateURL:      "https://templates.example.com/test-template.yaml",
		Template:         "/tmp/nuclei-templates/cves/test-template.yaml",
		TemplatePath:     "/tmp/nuclei-templates/cves/test-template.yaml",
		Type:             "http",
		Host:             "example.com",
		URL:              "https://example.com",
		Path:             "/admin",
		Matched:          "https://example.com/admin",
		IP:               "93.184.216.34",
		MatcherName:      "status-200",
		ExtractorName:    "version",
		ExtractedResults: []string{"v1.2.3", "v1.2.4"},
		CURLCommand:      "curl -X GET https://example.com/admin",
		Lines:            []int{0, 42},
		Timestamp:        time.Now(),
		Info: model.Info{
			Name:           "Test Finding",
			Authors:        stringslice.StringSlice{Value: "tester"},
			Description:    "A test vulnerability description.",
			Impact:         "Severe impact",
			Remediation:    "Update to latest version",
			Tags:           stringslice.StringSlice{Value: []string{"test", "rce"}},
			Reference:      stringslice.NewRawStringSlice([]string{"https://ref.example.com/a", "https://ref.example.com/b"}),
			SeverityHolder: severity.Holder{Severity: severity.High},
			Classification: &model.Classification{
				CWEID:     stringslice.StringSlice{Value: []string{"CWE-79"}},
				CVSSScore: 8.7,
			},
		},
	}
}

// helper-level unit tests

func TestNormalizeValue(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"   \t\n  ", ""},
		{"  hello  world  ", "hello world"},
		{"line1\nline2\tline3", "line1 line2 line3"},
		{"single", "single"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, normalizeValue(tt.in), "input=%q", tt.in)
	}
}

func TestNormalizeAndTruncate(t *testing.T) {
	require.Equal(t, "", normalizeAndTruncate("", 100))
	require.Equal(t, "hello", normalizeAndTruncate(" hello ", 100))
	require.Equal(t, "hello", normalizeAndTruncate("hello", 0))

	long := strings.Repeat("x", 500)
	got := normalizeAndTruncate(long, 100)
	require.Len(t, got, 100)
	require.True(t, strings.HasSuffix(got, "..."))
	require.Equal(t, strings.Repeat("x", 97)+"...", got)
}

func TestNormalizePath(t *testing.T) {
	require.Equal(t, "", normalizePath(""))
	require.Equal(t, "", normalizePath("   "))
	require.Equal(t, "a/b/c.yaml", normalizePath("a\\b\\c.yaml"))
	require.Equal(t, "/a/b", normalizePath("/a/./b"))
	require.Equal(t, "a/b", normalizePath("a/b/"))
}

func TestAppendIfMissing(t *testing.T) {
	out := appendIfMissing([]string{"a", "b"}, "a")
	require.Equal(t, []string{"a", "b"}, out)
	out = appendIfMissing([]string{"a", "b"}, "c")
	require.Equal(t, []string{"a", "b", "c"}, out)
}

func TestBuildCWETag(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"   ", ""},
		{"abc", ""},
		{"CWE-79", "external/cwe/cwe-79"},
		{"cwe-22", "external/cwe/cwe-22"},
		{"79", "external/cwe/cwe-79"},
		{"  CWE-89  ", "external/cwe/cwe-89"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, buildCWETag(tt.in), "input=%q", tt.in)
	}
}

func TestFirstNonEmpty(t *testing.T) {
	require.Equal(t, "", firstNonEmpty())
	require.Equal(t, "", firstNonEmpty("", "  "))
	require.Equal(t, "first", firstNonEmpty("first", "second"))
	require.Equal(t, "second", firstNonEmpty("", "second", "third"))
}

func TestFirstPositiveLine(t *testing.T) {
	require.Equal(t, 0, firstPositiveLine(nil))
	require.Equal(t, 0, firstPositiveLine([]int{}))
	require.Equal(t, 0, firstPositiveLine([]int{0, -1, 0}))
	require.Equal(t, 5, firstPositiveLine([]int{0, 0, 5, 7}))
	require.Equal(t, 7, firstPositiveLine([]int{7}))
}

func TestFormatExtractedResults(t *testing.T) {
	require.Equal(t, "", formatExtractedResults(nil))
	require.Equal(t, "", formatExtractedResults([]string{}))
	require.Equal(t, "", formatExtractedResults([]string{"", "  "}))

	require.Equal(t, "a, b", formatExtractedResults([]string{"a", "b"}))

	values := []string{"a", "b", "c", "d", "e", "f", "g"}
	got := formatExtractedResults(values)
	require.Contains(t, got, "a, b, c, d, e")
	require.Contains(t, got, "and 2 more")
}

func TestGetResultTarget(t *testing.T) {
	require.Equal(t, "https://example.com/match", getResultTarget(&output.ResultEvent{
		Matched: "https://example.com/match",
		URL:     "https://example.com",
	}))
	require.Equal(t, "https://example.com", getResultTarget(&output.ResultEvent{
		URL:  "https://example.com",
		Host: "example.com",
	}))
	require.Equal(t, "example.com", getResultTarget(&output.ResultEvent{Host: "example.com"}))
	require.Equal(t, "/path", getResultTarget(&output.ResultEvent{Path: "/path"}))
	require.Equal(t, "unknown target", getResultTarget(&output.ResultEvent{}))
}

func TestBuildArtifactURI(t *testing.T) {
	require.Equal(t,
		"cves/test.yaml",
		buildArtifactURI(&output.ResultEvent{Template: "/home/user/nuclei-templates/cves/test.yaml"}),
	)
	require.Equal(t,
		"cves/test.yaml",
		buildArtifactURI(&output.ResultEvent{Template: "C:\\src\\nuclei-templates\\cves\\test.yaml"}),
	)
	require.Equal(t,
		"local/template.yaml",
		buildArtifactURI(&output.ResultEvent{Template: "/local/template.yaml"}),
	)
	require.Equal(t,
		"some/file",
		buildArtifactURI(&output.ResultEvent{Path: "/some/file"}),
	)
	require.Equal(t,
		"nuclei-results/my-id.txt",
		buildArtifactURI(&output.ResultEvent{TemplateID: "my-id"}),
	)
	require.Equal(t,
		"nuclei-results/result.txt",
		buildArtifactURI(&output.ResultEvent{}),
	)
}

func TestBuildRuleTags(t *testing.T) {
	event := &output.ResultEvent{
		Info: model.Info{
			Tags: stringslice.StringSlice{Value: []string{"rce", "rce", "  "}},
			Classification: &model.Classification{
				CWEID: stringslice.StringSlice{Value: []string{"CWE-79"}},
			},
		},
	}
	tags := buildRuleTags(event)
	require.Equal(t, []string{"security", "rce", "external/cwe/cwe-79"}, tags)
}

func TestGetReferences(t *testing.T) {
	require.Nil(t, getReferences(&output.ResultEvent{}))

	refs := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		refs = append(refs, "https://example.com/r")
	}
	event := &output.ResultEvent{
		Info: model.Info{Reference: stringslice.NewRawStringSlice(refs)},
	}
	got := getReferences(event)
	require.Len(t, got, maxRuleReferences)
}

func TestAddDetail(t *testing.T) {
	var lines []string
	addDetail(&lines, "Label", "")
	require.Empty(t, lines)
	addDetail(&lines, "Label", "value")
	require.Equal(t, []string{"Label: value"}, lines)
}

func TestBuildLocationRegion(t *testing.T) {
	loc := buildLocation(&output.ResultEvent{Lines: []int{0, 42}}, "target")
	require.NotNil(t, loc.PhysicalLocation.Region)
	require.Equal(t, 42, loc.PhysicalLocation.Region.StartLine)

	loc = buildLocation(&output.ResultEvent{Lines: []int{0, 0}}, "target")
	require.Nil(t, loc.PhysicalLocation.Region)
}

func TestBuildRuleDescription(t *testing.T) {
	got := buildRuleDescription(&output.ResultEvent{
		TemplateURL: "https://example.com/t.yaml",
		Info:        model.Info{Description: "desc"},
	}, "fallback")
	require.Equal(t, "desc\nMore details at\nhttps://example.com/t.yaml", got)

	got = buildRuleDescription(&output.ResultEvent{}, "fallback name")
	require.Equal(t, "fallback name", got)
}

func TestBuildRuleHelpText(t *testing.T) {
	got := buildRuleHelpText(&output.ResultEvent{})
	require.Equal(t, "No additional template metadata was provided by the scanner.", got)

	event := makeEvent()
	got = buildRuleHelpText(event)
	require.Contains(t, got, "Impact: Severe impact")
	require.Contains(t, got, "Remediation: Update to latest version")
	require.Contains(t, got, "References:")
	require.Contains(t, got, "More details:")
}

func TestBuildRuleHelpMarkdown(t *testing.T) {
	got := buildRuleHelpMarkdown(makeEvent(), "Test Finding")
	require.Contains(t, got, "### Test Finding")
	require.Contains(t, got, "- **Impact:** Severe impact")
	require.Contains(t, got, "- **Remediation:** Update to latest version")
	require.Contains(t, got, "**References**")
}

func TestBuildResultMessage(t *testing.T) {
	msg := buildResultMessage(makeEvent(), "header", "test-template")
	require.NotNil(t, msg)
	require.Contains(t, msg.Text, "header")
	require.Contains(t, msg.Text, "Target: https://example.com/admin")
	require.Contains(t, msg.Text, "IP: 93.184.216.34")
	require.Contains(t, msg.Text, "Matcher: status-200")
	require.Contains(t, msg.Text, "Extractor: version")
	require.Contains(t, msg.Text, "Reproduce:")
	require.Contains(t, msg.Text, "```bash")
	require.Contains(t, msg.Markdown, "**Triage Details**")
	require.Contains(t, msg.Markdown, "- **Target:** https://example.com/admin")
}

func TestBuildResultProperties(t *testing.T) {
	props := buildResultProperties(makeEvent(), "https://example.com/admin")
	require.NotNil(t, props)
	require.Equal(t, "https://example.com/admin", props["target"])
	require.Equal(t, "status-200", props["matcher"])
	require.Equal(t, "version", props["extractor"])
	require.Contains(t, props["template-path"], "test-template.yaml")

	extracted, ok := props["extracted-results"].([]string)
	require.True(t, ok)
	require.Equal(t, []string{"v1.2.3", "v1.2.4"}, extracted)

	require.Nil(t, buildResultProperties(&output.ResultEvent{}, ""))
}

// severity table
func TestGetSeverity(t *testing.T) {
	exp, err := New(&Options{File: "x.sarif"})
	require.NoError(t, err)

	cases := []struct {
		sev   string
		level upstream.Level
		score string
	}{
		{"critical", upstream.Error, "9.4"},
		{"high", upstream.Error, "8"},
		{"medium", upstream.Note, "5"},
		{"low", upstream.Note, "2"},
		{"info", upstream.None, "1"},
	}
	for _, c := range cases {
		gotLevel, gotScore := exp.getSeverity(c.sev)
		require.Equal(t, c.level, gotLevel, "sev=%s", c.sev)
		require.Equal(t, c.score, gotScore, "sev=%s", c.sev)
	}
}

// integration: Export + Close round-trip

func TestNew_InitializesEmpty(t *testing.T) {
	exp, err := New(&Options{File: "x.sarif"})
	require.NoError(t, err)
	require.NotNil(t, exp.sarif)
	require.NotNil(t, exp.mutex)
	require.Empty(t, exp.rules)
	require.Empty(t, exp.rulemap)
}

func TestClose_NoEventsWritesNoFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)
	require.NoError(t, exp.Close())
	_, statErr := os.Stat(out)
	require.True(t, os.IsNotExist(statErr))
}

// A scan that finds nothing writes no report, but the report path may still
// hold the file of an earlier scan. Left in place, that stale file is uploaded
// as the current result and reports findings that this scan did not make.
func TestCloseWithoutFindingsRemovesStaleReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"stale-finding"}]}]}`), 0o644))

	exp, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "the report of an earlier scan must not survive a scan with no findings")
}

func TestCloseWithoutFindingsKeepsDevicePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /dev/null")
	}
	before, err := os.Lstat("/dev/null")
	if err != nil {
		t.Skip("/dev/null is not available")
	}

	exp, err := New(&Options{File: "/dev/null"})
	require.NoError(t, err)
	require.NoError(t, exp.Close())

	after, err := os.Lstat("/dev/null")
	require.NoError(t, err, "the device node must not be removed")
	require.True(t, os.SameFile(before, after))
}

// A scan writing to /dev/stdout must not remove the file stdout was redirected
// to. On Linux /dev/stdout follows /proc/self/fd to the regular redirect target,
// and on macOS it follows /dev/fd, so the target looks like a stale report.
func TestCloseWithoutFindingsKeepsRedirectedStdout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /dev/stdout")
	}
	if _, err := os.Stat("/dev/stdout"); err != nil {
		t.Skip("/dev/stdout is not available")
	}
	if os.Getenv("NUCLEI_TEST_REDIRECTED_STDOUT") == "1" {
		exp, err := New(&Options{File: "/dev/stdout"})
		require.NoError(t, err)
		require.NoError(t, exp.Close())
		return
	}

	out := filepath.Join(t.TempDir(), "results.txt")
	file, err := os.Create(out)
	require.NoError(t, err)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCloseWithoutFindingsKeepsRedirectedStdout$")
	cmd.Env = append(os.Environ(), "NUCLEI_TEST_REDIRECTED_STDOUT=1")
	cmd.Stdout = file
	cmd.Stderr = file
	runErr := cmd.Run()
	require.NoError(t, file.Close())
	require.NoError(t, runErr)
	_, statErr := os.Stat(out)
	require.NoError(t, statErr, "the file stdout was redirected to must stay in place")
}

// A symlinked report path has to lose the report it points at, not the link:
// removing the link would leave the stale findings at the target and the next
// scan with findings would never reach that target again.
func TestCloseWithoutFindingsRemovesStaleReportBehindASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "artifacts", "report.sarif")
	require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
	require.NoError(t, os.WriteFile(target, []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"stale-finding"}]}]}`), 0o644))
	link := filepath.Join(dir, "report.sarif")
	require.NoError(t, os.Symlink(target, link))

	exp, err := New(&Options{File: link})
	require.NoError(t, err)
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(target)
	require.True(t, os.IsNotExist(statErr), "the stale report behind the link must be removed")
	_, linkErr := os.Lstat(link)
	require.NoError(t, linkErr, "the link itself must stay in place")
	dest, err := os.Readlink(link)
	require.NoError(t, err)
	require.Equal(t, target, dest)
}

func TestClose_ReportFileURI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("checks a unix file URI")
	}
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	require.NoError(t, err)

	exp, err := New(&Options{File: "report.sarif"})
	require.NoError(t, err)
	require.NoError(t, exp.Export(makeEvent()))
	require.NoError(t, exp.Close())

	bin, err := os.ReadFile("report.sarif")
	require.NoError(t, err)
	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log))
	require.Len(t, log.Runs, 1)
	require.NotEmpty(t, log.Runs[0].Invocations)
	require.NotEmpty(t, log.Runs[0].Invocations[0].ResponseFiles)
	uri, err := url.Parse(log.Runs[0].Invocations[0].ResponseFiles[0].Uri)
	require.NoError(t, err)
	require.Equal(t, "file", uri.Scheme)
	wd, err = filepath.EvalSymlinks(wd)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(wd, "report.sarif"), uri.Path)
}

func TestFileURIResolvesSymlinkedParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a unix symlink")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	target := filepath.Join(root, "b", "sub")
	require.NoError(t, os.MkdirAll(target, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "a"), 0o755))
	require.NoError(t, os.Symlink(target, filepath.Join(root, "a", "link")))

	// the file lands in b/, so the URI must name b/report.sarif
	uri, err := url.Parse(fileURI(filepath.Join(root, "a", "link") + "/../report.sarif"))
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "b", "report.sarif"), uri.Path)

	// the same for a relative path, from a working directory reached
	// through a symlink (as /var is on macOS)
	t.Chdir(filepath.Join(root, "a", "link"))
	uri, err = url.Parse(fileURI("../report.sarif"))
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "b", "report.sarif"), uri.Path)
}

func TestFileURI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("checks a unix file URI")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir := filepath.Join(root, "nuclei out")
	require.NoError(t, os.Mkdir(dir, 0o755))

	got := fileURI(filepath.Join(dir, "report.sarif"))
	require.Contains(t, got, "/nuclei%20out/report.sarif")
	require.Equal(t, (&url.URL{Scheme: "file", Path: filepath.Join(dir, "report.sarif")}).String(), got)
}

func TestFileURIWindowsDriveRooted(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("checks a windows drive-rooted path")
	}
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	require.NoError(t, err)
	if strings.HasPrefix(filepath.VolumeName(wd), `\\`) {
		t.Skip("temp dir is on a UNC share, not a drive")
	}

	// `\report.sarif` is written at the root of the current drive, not in
	// the working directory
	uri, err := url.Parse(fileURI(`\report.sarif`))
	require.NoError(t, err)
	require.True(t, strings.EqualFold("/"+filepath.VolumeName(wd)+"/report.sarif", uri.Path), uri.Path)
}

func TestExport_Close_RoundTrip(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	require.NoError(t, exp.Export(makeEvent()))
	require.NoError(t, exp.Close())

	bin, err := os.ReadFile(out)
	require.NoError(t, err)
	require.NotEmpty(t, bin)

	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log), "output is not valid JSON / SarifLog")
	require.Equal(t, "2.1.0", log.Version)
	require.NotEmpty(t, log.Schema)
	require.Len(t, log.Runs, 1)

	run := log.Runs[0]
	require.Equal(t, "Nuclei", run.Tool.Driver.Name)
	require.Equal(t, "ProjectDiscovery", run.Tool.Driver.Organization)
	require.NotEmpty(t, run.Tool.Driver.DownloadUri)
	require.NotEmpty(t, run.Tool.Driver.InformationUri)
	require.Len(t, run.Tool.Driver.Rules, 1)

	rule := run.Tool.Driver.Rules[0]
	require.Equal(t, "test-template", rule.Id)
	require.Equal(t, "Test Finding", rule.Name)
	require.Equal(t, "https://templates.example.com/test-template.yaml", rule.HelpUri)
	require.NotNil(t, rule.ShortDescription)
	require.NotNil(t, rule.FullDescription)
	require.NotNil(t, rule.Help)

	require.Len(t, run.Result, 1)
	res := run.Result[0]
	require.Equal(t, "test-template", res.RuleId)
	require.Equal(t, 0, res.RuleIndex)
	require.Equal(t, upstream.Error, res.Level)
	require.NotNil(t, res.Message)
	require.Contains(t, res.Message.Text, "Test Finding")
	require.Contains(t, res.Message.Text, "test-template")
	require.Len(t, res.Locations, 1)

	require.Len(t, run.Invocations, 1)
	require.True(t, run.Invocations[0].ExecutionSuccessful)
}

func TestExport_FallbackRuleID(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	event := makeEvent()
	event.TemplateID = ""
	event.Info.Name = ""
	require.NoError(t, exp.Export(event))
	require.NoError(t, exp.Close())

	require.Len(t, exp.rules, 1)
	require.Equal(t, fallbackTemplateRuleID, exp.rules[0].Id)
	require.Equal(t, fallbackTemplateRuleID, exp.rules[0].Name)
}

func TestExport_StableRuleIndices(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	a := makeEvent()
	a.TemplateID = "rule-a"
	b := makeEvent()
	b.TemplateID = "rule-b"

	require.NoError(t, exp.Export(a))
	require.NoError(t, exp.Export(b))
	require.NoError(t, exp.Export(a))
	require.NoError(t, exp.Export(b))

	require.Len(t, exp.rules, 2)
	require.Equal(t, "rule-a", exp.rules[0].Id)
	require.Equal(t, "rule-b", exp.rules[1].Id)
	require.Equal(t, 0, exp.rulemap["rule-a"])
	require.Equal(t, 1, exp.rulemap["rule-b"])

	require.NoError(t, exp.Close())

	bin, err := os.ReadFile(out)
	require.NoError(t, err)
	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log))
	require.Len(t, log.Runs, 1)
	require.Len(t, log.Runs[0].Result, 4)

	for i, want := range []string{"rule-a", "rule-b", "rule-a", "rule-b"} {
		res := log.Runs[0].Result[i]
		require.Equal(t, want, res.RuleId, "result %d ruleId", i)
		require.Equal(t, log.Runs[0].Tool.Driver.Rules[res.RuleIndex].Id, res.RuleId,
			"result %d index points to wrong rule", i)
	}
}

// The rule describes the template whatever finding arrives first, and each
// finding carries the text filled for it, while text the template wrote stays
// on the rule.
func TestExport_FilledInfoStaysOnTheFinding(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	written := makeEvent().Info
	written.Description = "Service {{version}} found on {{host}}:6379"
	first := makeEvent()
	first.TemplateInfo = &written
	first.Info.Description = "Service 6.0.9 found on 10.0.0.2:6379"
	second := makeEvent()
	second.TemplateInfo = &written
	second.Info.Description = "Service 7.2.4 found on 10.0.0.1:6379"
	require.NoError(t, exp.Export(first))
	require.NoError(t, exp.Export(second))
	require.NoError(t, exp.Close())

	bin, err := os.ReadFile(out)
	require.NoError(t, err)
	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log))
	run := log.Runs[0]

	require.Len(t, run.Tool.Driver.Rules, 1)
	rule := run.Tool.Driver.Rules[0]
	require.Contains(t, rule.FullDescription.Text, "Service {{version}} found on {{host}}:6379")
	require.NotContains(t, rule.FullDescription.Text, "6.0.9")
	require.Contains(t, rule.Help.Text, "Impact: Severe impact")
	require.Len(t, run.Result, 2)
	require.Contains(t, run.Result[0].Message.Text, "Description: Service 6.0.9 found on 10.0.0.2:6379")
	require.Contains(t, run.Result[1].Message.Text, "Description: Service 7.2.4 found on 10.0.0.1:6379")
	require.NotContains(t, run.Result[1].Message.Text, "Impact:")
}

func TestBuildResultMessageKeepsFilledInfoWhole(t *testing.T) {
	event := makeEvent()
	written := event.Info
	event.TemplateInfo = &written
	event.Info.Description = strings.Repeat("x", 2*maxDetailValueLength)

	message := buildResultMessage(event, "header", "test-template")

	require.Contains(t, message.Text, "Description: "+event.Info.Description)
}

// A placeholder such as {{body}} cannot pour a whole response into the report.
func TestBuildResultMessageCapsFilledInfo(t *testing.T) {
	event := makeEvent()
	written := event.Info
	event.TemplateInfo = &written
	event.Info.Description = strings.Repeat("x", 2*maxInfoValueLength)

	message := buildResultMessage(event, "header", "test-template")

	require.Contains(t, message.Text, "Description: "+strings.Repeat("x", maxInfoValueLength-3)+"...")
	require.NotContains(t, message.Text, strings.Repeat("x", maxInfoValueLength))
}

// Static info describes the template, so it stays on the rule as before.
func TestExport_StaticInfoStaysOnTheRule(t *testing.T) {
	exp, err := New(&Options{File: filepath.Join(t.TempDir(), "report.sarif")})
	require.NoError(t, err)

	require.NoError(t, exp.Export(makeEvent()))

	require.Contains(t, exp.rules[0].FullDescription.Text, "A test vulnerability description.")
	require.NotContains(t, buildResultMessage(makeEvent(), "header", "test-template").Text, "Description:")
}

func TestExport_CVSSScoreOverridesSeverity(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	event := makeEvent()
	event.Info.SeverityHolder.Severity = severity.Medium
	event.Info.Classification.CVSSScore = 7.3
	require.NoError(t, exp.Export(event))

	require.Len(t, exp.rules, 1)
	props, ok := exp.rules[0].Properties.(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "7.3", props["security-severity"])
}

func TestExport_Concurrency(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	exp, err := New(&Options{File: out})
	require.NoError(t, err)

	const workers = 64
	var wg sync.WaitGroup
	wg.Add(workers)
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			errs <- exp.Export(makeEvent())
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		require.NoError(t, e)
	}

	require.Len(t, exp.rules, 1)
	require.NoError(t, exp.Close())

	bin, err := os.ReadFile(out)
	require.NoError(t, err)
	var log upstream.SarifLog
	require.NoError(t, json.Unmarshal(bin, &log))
	require.Len(t, log.Runs[0].Result, workers)
}

func TestSarifExportIncludesConfidence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "out.sarif")
	exporter, err := New(&Options{File: file})
	require.NoError(t, err)

	event := &output.ResultEvent{
		TemplateID: "test-template",
		Host:       "example.com",
		Path:       "/x",
		Info: model.Info{
			Name:           "Test Template",
			Description:    "desc",
			SeverityHolder: severity.Holder{Severity: severity.High},
		},
		Confidence:      "high",
		ConfidenceScore: 85,
	}
	require.NoError(t, exporter.Export(event))
	require.NoError(t, exporter.Close())

	data, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Contains(t, string(data), "confidence")
	require.Contains(t, string(data), "confidence-score")
	require.Contains(t, string(data), `"target"`)
}

// A '..' that follows a symlinked directory names the file the kernel names, not
// the one a lexical clean would: here the report is b/report.sarif, and
// a/report.sarif is a link to a device that must not be mistaken for it.
func TestCloseWithoutFindingsResolvesADirectorySymlinkBeforeDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "a"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "b", "nested"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("..", "b", "nested"), filepath.Join(dir, "a", "link")))

	stale := filepath.Join(dir, "b", "report.sarif")
	require.NoError(t, os.WriteFile(stale, []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"stale-finding"}]}]}`), 0o644))
	unrelated := filepath.Join(dir, "a", "report.sarif")
	require.NoError(t, os.Symlink(os.DevNull, unrelated))

	// Not filepath.Join: that would collapse the '..' before the filesystem sees
	// the symlink it follows.
	configured := dir + string(filepath.Separator) + "a" + string(filepath.Separator) + "link" +
		string(filepath.Separator) + ".." + string(filepath.Separator) + "report.sarif"

	exp, err := New(&Options{File: configured})
	require.NoError(t, err)
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(stale)
	require.True(t, os.IsNotExist(statErr), "the report the configured path names must be removed")
	_, linkErr := os.Lstat(unrelated)
	require.NoError(t, linkErr, "the unrelated link must be left in place")
}

// A descriptor reached through a symlinked directory is the same stream as the
// descriptor itself, so it is not a stale report either.
func TestCloseWithoutFindingsKeepsADescriptorBehindASymlinkedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /proc/self/fd")
	}
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("/proc/self/fd is not available")
	}

	file, err := os.Create(filepath.Join(t.TempDir(), "results.txt"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })

	dir := t.TempDir()
	require.NoError(t, os.Symlink("/proc/self/fd", filepath.Join(dir, "fds")))

	exp, err := New(&Options{File: filepath.Join(dir, "fds", fmt.Sprintf("%d", file.Fd()))})
	require.NoError(t, err)
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(file.Name())
	require.NoError(t, statErr, "the file the descriptor points at must stay in place")
}

func TestIsDevicePathRecognizesEveryDescriptorName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows path cannot name /proc, and Clean rewrites its separators")
	}
	pid := os.Getpid()
	cases := []struct {
		path string
		want bool
	}{
		{path: "/proc/self/fd/1", want: true},
		{path: fmt.Sprintf("/proc/%d/fd/1", pid), want: true},
		{path: "/proc/thread-self/fd/1", want: true},
		{path: "/proc/self/task/1234/fd/1", want: true},
		{path: fmt.Sprintf("/proc/%d/task/1234/fd/1", pid), want: true},
		{path: "/proc/self/status", want: false},
		{path: "/proc/self/task/1234/status", want: false},
		{path: "/proc/self/task/notanumber/fd/1", want: false},
	}
	for _, test := range cases {
		require.Equal(t, test.want, isDevicePath(test.path), "isDevicePath(%q)", test.path)
	}
}

func TestIsDevicePathPreservesAChainPastItsHopLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	dir := t.TempDir()
	last := filepath.Join(dir, "link-0")
	require.NoError(t, os.Symlink(os.DevNull, last))
	for i := 1; i <= 41; i++ {
		link := filepath.Join(dir, fmt.Sprintf("link-%d", i))
		require.NoError(t, os.Symlink(last, link))
		last = link
	}
	require.True(t, isDevicePath(last), "a chain the check cannot classify is preserved, not cleaned")
}

func TestCloseWithoutFindingsKeepsALinkWhoseTargetIsGone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "report.sarif")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing", "report.sarif"), link))

	// New refuses a path it cannot write, so it is given a writable one and
	// the configured path is swapped in afterwards: Close is what this case is
	// about.
	exp, err := New(&Options{File: filepath.Join(dir, "writable.sarif")})
	require.NoError(t, err)
	exp.options.File = link
	require.NoError(t, exp.Close())

	dest, err := os.Readlink(link)
	require.NoError(t, err, "the configured link must survive cleanup")
	require.Equal(t, filepath.Join(dir, "missing", "report.sarif"), dest)
}

// A configured report link can name a stream through a relative target whose
// directory parts hold a symlink. The target is resolved the way the kernel
// resolves it, so the descriptor is recognised and the file behind it survives.
func TestCloseWithoutFindingsKeepsADescriptorBehindARelativeTarget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the descriptor paths this covers are Linux-specific")
	}
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	require.NoError(t, os.MkdirAll(a, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(b, "nested"), 0o755))
	stream, err := os.Create(filepath.Join(dir, "stdout-target"))
	require.NoError(t, err)
	defer func() { _ = stream.Close() }()
	require.NoError(t, os.Symlink(fmt.Sprintf("/proc/self/fd/%d", stream.Fd()), filepath.Join(b, "device")))
	require.NoError(t, os.Symlink("../b/nested", filepath.Join(a, "link")))
	report := filepath.Join(a, "report.sarif")
	require.NoError(t, os.Symlink("link/../device", report))

	exp, err := New(&Options{File: filepath.Join(dir, "writable.sarif")})
	require.NoError(t, err)
	exp.options.File = report
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(filepath.Join(dir, "stdout-target"))
	require.NoError(t, statErr, "the file behind the descriptor must survive cleanup")
}

// The same layout with an absolute target: the directory parts of the target
// hold a symlink and a '..', so the descriptor is only reached when they are
// resolved the way the kernel resolves them.
func TestCloseWithoutFindingsKeepsADescriptorBehindAnAbsoluteTarget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the descriptor paths this covers are Linux-specific")
	}
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	require.NoError(t, os.MkdirAll(a, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(b, "nested"), 0o755))
	stream, err := os.Create(filepath.Join(dir, "stdout-target"))
	require.NoError(t, err)
	defer func() { _ = stream.Close() }()
	require.NoError(t, os.Symlink(fmt.Sprintf("/proc/self/fd/%d", stream.Fd()), filepath.Join(b, "device")))
	require.NoError(t, os.Symlink("../b/nested", filepath.Join(a, "link")))
	report := filepath.Join(a, "report.sarif")
	sep := string(filepath.Separator)
	// The target is written as it would be by hand, so the '..' is still there:
	// filepath.Join would collapse it before the link is ever followed.
	require.NoError(t, os.Symlink(a+sep+"link"+sep+".."+sep+"device", report))
	require.True(t, isDevicePath(report), "the descriptor behind the absolute target is recognised")

	exp, err := New(&Options{File: filepath.Join(dir, "writable.sarif")})
	require.NoError(t, err)
	exp.options.File = report
	require.NoError(t, exp.Close())

	_, statErr := os.Stat(filepath.Join(dir, "stdout-target"))
	require.NoError(t, statErr, "the file behind the descriptor must survive cleanup")
}
