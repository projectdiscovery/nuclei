package targetprofile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const templatesDir = "/templates"

func newTemplate(path, id string, sev severity.Severity, product string, tags ...string) *templates.Template {
	info := model.Info{
		Tags:           stringslice.StringSlice{Value: tags},
		SeverityHolder: severity.Holder{Severity: sev},
	}
	if product != "" {
		info.Metadata = map[string]any{"product": product}
	}
	return &templates.Template{ID: id, Path: filepath.Join(templatesDir, path), Info: info}
}

var (
	thinkphpRCE  = newTemplate("http/cves/thinkphp-rce.yaml", "thinkphp-rce", severity.Critical, "thinkphp", "cve", "thinkphp", "rce")
	tomcatPanel  = newTemplate("http/exposed-panels/tomcat-panel.yaml", "tomcat-panel", severity.Info, "tomcat", "panel", "tomcat")
	ghostcat     = newTemplate("network/cves/CVE-2020-1938.yaml", "CVE-2020-1938", severity.Critical, "geode", "cve", "apache", "tomcat")
	gitConfig    = newTemplate("http/exposures/git-config.yaml", "git-config", severity.Medium, "", "exposure", "git")
	allTemplates = []*templates.Template{thinkphpRCE, tomcatPanel, ghostcat, gitConfig}
)

func selected(t *testing.T, r *Registry, input string) []string {
	t.Helper()
	return selectedFrom(t, r, input, allTemplates)
}

func selectedFrom(t *testing.T, r *Registry, input string, tpls []*templates.Template) []string {
	t.Helper()
	selection := r.For(&contextargs.MetaInput{Input: input})
	var ids []string
	for _, tpl := range tpls {
		if selection == nil || selection.Allows(tpl.Path) {
			ids = append(ids, tpl.ID)
		}
	}
	return ids
}

func bindLine(t *testing.T, r *Registry, line string) string {
	t.Helper()
	parsed, err := r.ParseLine(line)
	require.NoError(t, err)
	r.Bind(&contextargs.MetaInput{Input: parsed.Target, CustomIP: parsed.IP}, parsed.Selection)
	return parsed.Target
}

func input(target string) *contextargs.MetaInput {
	return &contextargs.MetaInput{Input: target}
}

func TestParseLineRejectsInvalidLines(t *testing.T) {
	r := NewRegistry(templatesDir)
	for name, line := range map[string]string{
		"malformed json":   `{"target": "a.com"`,
		"missing target":   `{"tags": ["cve"]}`,
		"unknown key":      `{"target": "a.com", "tag": ["cve"]}`,
		"invalid severity": `{"target": "a.com", "severity": ["urgent"]}`,
		"invalid type":     `{"target": "a.com", "type": ["smtp"]}`,
		"non string value": `{"target": "a.com", "tags": [1]}`,
		"missing profile":  `{"target": "a.com", "profile": "does-not-exist"}`,
		"non string ip":    `{"target": "a.com", "ip": 10}`,
		"invalid ip":       `{"target": "a.com", "ip": "10.0.0"}`,
		"ip with zone":     `{"target": "a.com", "ip": "fe80::1%eth0"}`,
		"unspecified ip":   `{"target": "a.com", "ip": "0.0.0.0"}`,
		"ip target":        `{"target": "https://192.0.2.1", "ip": "192.0.2.10"}`,
		"cidr target":      `{"target": "192.0.2.0/24", "ip": "192.0.2.10"}`,
		"asn target":       `{"target": "AS13335", "ip": "192.0.2.10"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := r.ParseLine(line)
			require.Error(t, err)
		})
	}
}

func TestParseLineIP(t *testing.T) {
	r := NewRegistry(templatesDir)
	for line, want := range map[string]Line{
		`{"target": "https://a.com", "ip": "192.0.2.10"}`:             {Target: "https://a.com", IP: "192.0.2.10"},
		`{"target": "a.com:8443", "ip": " 2001:DB8::1 "}`:             {Target: "a.com:8443", IP: "2001:db8::1"},
		`{"target": "a.com", "ip": "::ffff:192.0.2.10"}`:              {Target: "a.com", IP: "192.0.2.10"},
		`{"target": "a.com"}`:                                         {Target: "a.com"},
		`{"target": "https://a.com", "ip": "192.0.2.10", "tags": []}`: {Target: "https://a.com", IP: "192.0.2.10"},
	} {
		t.Run(line, func(t *testing.T) {
			parsed, err := r.ParseLine(line)
			require.NoError(t, err)
			require.Equal(t, want, parsed)
		})
	}
	require.False(t, r.Scoped(), "lines that only set an ip do not scope the scan")
	require.Nil(t, r.LoadFilter())
}

func TestPinnedTargetsKeepTheirSelection(t *testing.T) {
	r := NewRegistry(templatesDir)
	bindLine(t, r, `{"target": "https://a.com", "ip": "192.0.2.10", "tags": ["thinkphp"]}`)
	bindLine(t, r, `{"target": "https://a.com", "ip": "192.0.2.11", "tags": ["tomcat"]}`)
	bindLine(t, r, `{"target": "https://a.com", "ip": "192.0.2.12"}`)
	r.Prepare(allTemplates)

	selectedFor := func(ip string) []string {
		selection := r.For(&contextargs.MetaInput{Input: "https://a.com", CustomIP: ip})
		var ids []string
		for _, tpl := range allTemplates {
			if selection == nil || selection.Allows(tpl.Path) {
				ids = append(ids, tpl.ID)
			}
		}
		return ids
	}
	require.Equal(t, []string{"thinkphp-rce"}, selectedFor("192.0.2.10"))
	require.Equal(t, []string{"tomcat-panel", "CVE-2020-1938"}, selectedFor("192.0.2.11"))
	require.Equal(t, []string{"thinkphp-rce", "tomcat-panel", "CVE-2020-1938", "git-config"}, selectedFor("192.0.2.12"))
}

func TestProfileMustBeAnID(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "profiles", "php.yml"), []byte("tags: [thinkphp]\n"), 0o600))
	outside := filepath.Join(dir, "outside.yml")
	require.NoError(t, os.WriteFile(outside, []byte("tags: [tomcat]\n"), 0o600))

	r := NewRegistry(dir)
	for _, profile := range []string{outside, "../outside.yml", "../outside", "profiles/php.yml", "php.yml", `profiles\php`, ".."} {
		t.Run(profile, func(t *testing.T) {
			line, err := json.Marshal(map[string]string{"target": "a.com", "profile": profile})
			require.NoError(t, err)
			_, err = r.ParseLine(string(line))
			require.ErrorContains(t, err, "profile ID")
		})
	}

	parsed, err := r.ParseLine(`{"target": "a.com", "profile": "php"}`)
	require.NoError(t, err)
	require.Equal(t, []string{"thinkphp"}, parsed.Selection.rules[0].filter.Tags)
}

func TestSelectionFilters(t *testing.T) {
	r := NewRegistry(templatesDir)
	tags := bindLine(t, r, `{"target": "https://a.com", "tags": ["thinkphp"]}`)
	commaTags := bindLine(t, r, `{"target": "https://b.com", "tags": "tomcat, exposure"}`)
	sev := bindLine(t, r, `{"target": "https://c.com", "severity": ["critical"], "exclude-id": ["CVE-2020-1938"]}`)
	paths := bindLine(t, r, `{"target": "https://d.com", "templates": ["http/"]}`)
	r.Prepare(allTemplates)

	require.Equal(t, []string{"thinkphp-rce"}, selected(t, r, tags))
	require.Equal(t, []string{"tomcat-panel", "CVE-2020-1938", "git-config"}, selected(t, r, commaTags))
	require.Equal(t, []string{"thinkphp-rce"}, selected(t, r, sev))
	require.Equal(t, []string{"thinkphp-rce", "tomcat-panel", "git-config"}, selected(t, r, paths))
	require.Equal(t, []string{"thinkphp-rce", "tomcat-panel", "CVE-2020-1938", "git-config"}, selected(t, r, "https://unlisted.com"))
}

func TestSelectionTech(t *testing.T) {
	r := NewRegistry(templatesDir)
	tomcat := bindLine(t, r, `{"target": "https://a.com", "tech": ["Apache Tomcat"]}`)
	php := bindLine(t, r, `{"target": "https://b.com", "tech": ["ThinkPHP"], "severity": ["critical", "medium"]}`)
	r.Prepare(allTemplates)

	// product-bound templates follow the tech list, generic ones always run;
	// Ghostcat declares product "geode" but is kept by its tomcat tag
	require.Equal(t, []string{"tomcat-panel", "CVE-2020-1938", "git-config"}, selected(t, r, tomcat))
	require.Equal(t, []string{"thinkphp-rce", "git-config"}, selected(t, r, php))
}

func TestProfileWithInlineOverride(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles"), 0o755))
	profile := "code: true\ntags:\n  - thinkphp\nseverity:\n  - info\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "profiles", "php.yml"), []byte(profile), 0o600))

	r := NewRegistry(dir)
	parsed, err := r.ParseLine(`{"target": "https://a.com", "profile": "php", "severity": "critical"}`)
	require.NoError(t, err)
	require.Len(t, parsed.Selection.rules, 1)
	require.Equal(t, []string{"thinkphp"}, parsed.Selection.rules[0].filter.Tags)
	require.Equal(t, []severity.Severity{severity.Critical}, parsed.Selection.rules[0].filter.Severities)
	require.Equal(t, "https://a.com", parsed.Target)
}

func TestDuplicateTargetsMerge(t *testing.T) {
	r := NewRegistry(templatesDir)
	phpLine, err := r.ParseLine(`{"target": "https://a.com", "tags": ["thinkphp"]}`)
	require.NoError(t, err)
	tomcatLine, err := r.ParseLine(`{"target": "https://a.com", "tags": ["tomcat"]}`)
	require.NoError(t, err)
	php, tomcat := phpLine.Selection, tomcatLine.Selection

	r.Bind(input("https://a.com"), php)
	r.Merge(input("https://a.com"), tomcat)
	r.Merge(input("https://a.com"), php)
	r.Bind(input("https://b.com"), php)
	r.Merge(input("https://b.com"), nil)
	r.Bind(input("https://c.com"), nil)
	r.Merge(input("https://c.com"), php)
	r.Prepare(allTemplates)

	require.Equal(t, []string{"thinkphp-rce", "tomcat-panel", "CVE-2020-1938"}, selected(t, r, "https://a.com"))
	require.Nil(t, r.For(&contextargs.MetaInput{Input: "https://b.com"}), "a plain duplicate lifts the restriction")
	require.Nil(t, r.For(&contextargs.MetaInput{Input: "https://c.com"}), "a plain target stays unrestricted")

	again, err := r.ParseLine(`{"target": "https://z.com", "tags": ["thinkphp"]}`)
	require.NoError(t, err)
	require.Same(t, php, again.Selection, "identical selectors are interned")
}

func TestLoadFilter(t *testing.T) {
	t.Run("union of selections", func(t *testing.T) {
		r := NewRegistry(templatesDir)
		bindLine(t, r, `{"target": "https://a.com", "tags": ["thinkphp"]}`)
		bindLine(t, r, `{"target": "https://b.com", "tech": ["tomcat"], "severity": ["info"]}`)
		filter := r.LoadFilter()
		require.NotNil(t, filter)

		r.Prepare(allTemplates)
		var loaded []string
		for _, tpl := range allTemplates {
			if filter(r.metadata[tpl.Path]) {
				loaded = append(loaded, tpl.ID)
			}
		}
		require.Equal(t, []string{"thinkphp-rce", "tomcat-panel"}, loaded)
	})

	t.Run("unrestricted target loads everything", func(t *testing.T) {
		r := NewRegistry(templatesDir)
		bindLine(t, r, `{"target": "https://a.com", "tags": ["thinkphp"]}`)
		r.Bind(input("https://b.com"), nil)
		require.Nil(t, r.LoadFilter())
	})

	t.Run("plain duplicate of a target line loads everything", func(t *testing.T) {
		r := NewRegistry(templatesDir)
		target := bindLine(t, r, `{"target": "https://a.com", "tags": ["thinkphp"]}`)
		r.Merge(input(target), nil)
		require.Nil(t, r.LoadFilter())
	})
}

func TestTechTokens(t *testing.T) {
	for tech, want := range map[string][]string{
		"nginx":         {"nginx"},
		"ThinkPHP":      {"thinkphp"},
		"apache_tomcat": {"apache-tomcat"},
		"Apache Tomcat": {"apache-tomcat", "apache", "tomcat"},
		"apache:tomcat": {"apache-tomcat", "apache", "tomcat"},
		"Microsoft IIS": {"microsoft-iis", "microsoft", "iis"},
		"  ":            nil,
	} {
		require.Equal(t, want, techTokens(tech), tech)
	}
}

func TestBindTechNarrowsOnlyTargetsWithoutASelection(t *testing.T) {
	r := NewRegistry(templatesDir)
	profiled := bindLine(t, r, `{"target": "https://a.example", "tags": ["thinkphp"]}`)
	require.NoError(t, r.BindTech(input(profiled), []string{"tomcat"}, nil))
	require.NoError(t, r.BindTech(input("https://b.example"), []string{"tomcat-detect", "Apache Tomcat"}, nil))
	r.Prepare(allTemplates)

	require.Equal(t, []string{"thinkphp-rce"}, selected(t, r, profiled), "its own selection is kept")
	require.Equal(t, []string{"tomcat-panel", "CVE-2020-1938", "git-config"}, selected(t, r, "https://b.example"))
	require.Len(t, selected(t, r, "https://c.example"), len(allTemplates), "nothing detected, nothing skipped")
}

func TestBindTechKeepsALineWidenedByAPlainDuplicate(t *testing.T) {
	r := NewRegistry(templatesDir)
	target := bindLine(t, r, `{"target": "https://a.example", "tags": ["thinkphp"]}`)
	r.Merge(input(target), nil)
	require.NoError(t, r.BindTech(input(target), []string{"tomcat"}, nil))
	r.Prepare(allTemplates)

	require.Len(t, selected(t, r, target), len(allTemplates), "the union runs everything, thinkphp-rce included")
}

func TestTechVersionsKeepWholeNames(t *testing.T) {
	require.Equal(t, map[string]string{"apache-tomcat": "9.0.1", "apache": "2.4.1", "jenkins": "2.150.1"},
		techVersions([]string{"Apache Tomcat=9.0.1", "jenkins=2.150.1", "apache=2.4.1", "broken", "empty="}),
		"a version belongs to the whole name, not its words")
	require.Equal(t, map[string]string{"jenkins": "2.150.1"}, techVersions([]string{"jenkins=2.150.1", "tomcat=9.0.1", "Tomcat=10.1.0"}), "a name two pairs disagree on is dropped")
}

func TestBindTechKeepsVersionsPerTarget(t *testing.T) {
	r := NewRegistry(templatesDir)
	require.NoError(t, r.BindTech(input("https://a.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"9.0.1"}}))
	require.NoError(t, r.BindTech(input("https://b.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"10.1.0"}}))
	require.NoError(t, r.BindTech(input("https://c.example"), []string{"tomcat"}, nil))
	require.NoError(t, r.BindTech(input("https://d.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"9.0.1"}, "Tomcat": {"10.1.0"}, "jenkins": {"2.150.1"}}))

	versionOf := func(target string) map[string]string {
		return r.For(input(target)).(*Selection).rules[0].versions
	}
	require.Equal(t, map[string]string{"tomcat": "9.0.1"}, versionOf("https://a.example"))
	require.Equal(t, map[string]string{"tomcat": "10.1.0"}, versionOf("https://b.example"))
	require.Nil(t, versionOf("https://c.example"))
	require.Equal(t, map[string]string{"jenkins": "2.150.1"}, versionOf("https://d.example"), "spellings of one product that disagree leave its version unknown")
}

func TestTargetLineCannotSetTechVersion(t *testing.T) {
	r := NewRegistry(templatesDir)
	_, err := r.ParseLine(`{"target": "https://a.example", "tech": ["tomcat"], "tech-version": ["tomcat=1.0"]}`)
	require.ErrorContains(t, err, "unknown keys tech-version")
}

func withAffectedVersions(tpl *templates.Template, constraints ...any) *templates.Template {
	clone := *tpl
	clone.Info.Metadata = map[string]any{"product": tpl.Info.Metadata["product"], "affected-versions": constraints}
	return &clone
}

func TestBindTechSkipsTemplatesOutsideAffectedVersions(t *testing.T) {
	tomcatCVE := withAffectedVersions(newTemplate("http/cves/tomcat-cve.yaml", "tomcat-cve", severity.High, "tomcat", "cve", "tomcat"), ">= 9.0.0, < 9.0.31", "< 8.5.51")
	badRange := withAffectedVersions(newTemplate("http/cves/tomcat-bad.yaml", "tomcat-bad", severity.High, "tomcat", "cve", "tomcat"), "not a range")
	exact := withAffectedVersions(newTemplate("http/cves/tomcat-exact.yaml", "tomcat-exact", severity.High, "tomcat", "cve", "tomcat"), "== 9.0.30")
	// bound to tomcat through its tags only, so its product's version is unknown
	ghostcatRanged := withAffectedVersions(ghostcat, "< 9.0.31")
	tpls := []*templates.Template{tomcatCVE, badRange, exact, ghostcatRanged, tomcatPanel}

	r := NewRegistry(templatesDir)
	for target, versions := range map[string]map[string][]string{
		"https://vulnerable.example": {"tomcat": {"9.0.30"}},
		"https://old.example":        {"tomcat": {"8.5.0"}},
		"https://patched.example":    {"tomcat": {"10.1.0"}},
		"https://garbled.example":    {"tomcat": {"not-a-version"}},
		"https://rc.example":         {"tomcat": {"9.0.30-RC1"}},
		"https://unknown.example":    nil,
	} {
		require.NoError(t, r.BindTech(input(target), []string{"tomcat"}, versions))
	}
	r.Prepare(tpls)

	all := []string{"tomcat-cve", "tomcat-bad", "tomcat-exact", "CVE-2020-1938", "tomcat-panel"}
	require.Equal(t, all, selectedFrom(t, r, "https://vulnerable.example", tpls), "== is equality, as in compare_versions")
	require.Equal(t, []string{"tomcat-cve", "tomcat-bad", "CVE-2020-1938", "tomcat-panel"}, selectedFrom(t, r, "https://old.example", tpls), "any one range is enough")
	require.Equal(t, []string{"tomcat-bad", "CVE-2020-1938", "tomcat-panel"}, selectedFrom(t, r, "https://patched.example", tpls), "only templates whose ranges exclude 10.1.0 are skipped")
	require.Equal(t, all, selectedFrom(t, r, "https://garbled.example", tpls), "a version that does not parse skips nothing")
	require.Equal(t, all, selectedFrom(t, r, "https://rc.example", tpls), "a pre-release skips nothing")
	require.Equal(t, all, selectedFrom(t, r, "https://unknown.example", tpls))

	patched := r.For(input("https://patched.example")).(*Selection)
	require.True(t, patched.SkipsForVersion(tomcatCVE.Path))
	require.False(t, patched.SkipsForVersion(tomcatPanel.Path))
	require.False(t, patched.SkipsForVersion(thinkphpRCE.Path), "unknown to Prepare")
}

func TestSkipsForVersionRequiresVersionToBeTheOnlyFilter(t *testing.T) {
	tomcatCVE := withAffectedVersions(newTemplate("http/cves/tomcat-cve.yaml", "tomcat-cve", severity.High, "tomcat", "cve"), "< 9.0.31")
	for name, sel := range map[string]selector{
		"severity": {
			keyTech:        []string{"tomcat"},
			keyTechVersion: []string{"tomcat=10.1.0"},
			keySeverity:    []string{"info"},
		},
		"path": {
			keyTech:        []string{"tomcat"},
			keyTechVersion: []string{"tomcat=10.1.0"},
			keyTemplates:   []string{"network/"},
		},
		"tech": {
			keyTech:        []string{"php"},
			keyTechVersion: []string{"tomcat=10.1.0"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewRegistry(templatesDir)
			compiled, err := r.internRule(sel)
			require.NoError(t, err)
			r.Bind(input("https://patched.example"), r.internSelection([]*rule{compiled}))
			r.Prepare([]*templates.Template{tomcatCVE})

			selection := r.For(input("https://patched.example")).(*Selection)
			require.False(t, selection.Allows(tomcatCVE.Path))
			require.False(t, selection.SkipsForVersion(tomcatCVE.Path), "the version is not why the template is skipped")
		})
	}
}

func TestBindTechFailsOpenOnPrereleaseConstraintBoundAndMalformedRanges(t *testing.T) {
	letterBound := withAffectedVersions(newTemplate("http/cves/openssl-letter.yaml", "openssl-letter", severity.High, "openssl", "cve", "openssl"), "< 1.0.1g")
	badList := withAffectedVersions(newTemplate("http/cves/tomcat-list.yaml", "tomcat-list", severity.High, "tomcat", "cve", "tomcat"), "< 1.0", 2.0)

	r := NewRegistry(templatesDir)
	require.NoError(t, r.BindTech(input("https://openssl.example"), []string{"openssl"}, map[string][]string{"openssl": {"1.0.1"}}))
	require.NoError(t, r.BindTech(input("https://tomcat.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"2.0"}}))
	r.Prepare([]*templates.Template{letterBound, badList})

	require.Equal(t, []string{"openssl-letter"}, selectedFrom(t, r, "https://openssl.example", []*templates.Template{letterBound}), "a prerelease bound keeps the template")
	require.Equal(t, []string{"tomcat-list"}, selectedFrom(t, r, "https://tomcat.example", []*templates.Template{badList}), "a malformed list entry keeps the template")
}

func TestAllowsIgnoresSharedDecisionsForVersionedTemplates(t *testing.T) {
	tomcatCVE := withAffectedVersions(newTemplate("http/cves/tomcat-cve.yaml", "tomcat-cve", severity.High, "tomcat", "cve", "tomcat"), "< 9.0.31")
	for _, patchedFirst := range []bool{true, false} {
		r := NewRegistry(templatesDir)
		require.NoError(t, r.BindTech(input("https://patched.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"10.1.0"}}))
		require.NoError(t, r.BindTech(input("https://vulnerable.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"9.0.30"}}))
		r.Prepare([]*templates.Template{tomcatCVE, tomcatPanel})

		patched := r.For(input("https://patched.example")).(*Selection)
		vulnerable := r.For(input("https://vulnerable.example")).(*Selection)
		require.NotSame(t, patched, vulnerable)
		vulnerable.decisions = patched.decisions // as selections that differ only in versions would share

		check := func() {
			require.False(t, patched.Allows(tomcatCVE.Path))
			require.True(t, vulnerable.Allows(tomcatCVE.Path))
			require.True(t, patched.SkipsForVersion(tomcatCVE.Path))
			require.False(t, vulnerable.SkipsForVersion(tomcatCVE.Path))
		}
		if patchedFirst {
			patched.Allows(tomcatCVE.Path)
		} else {
			vulnerable.Allows(tomcatCVE.Path)
		}
		check()
		require.True(t, patched.Allows(tomcatPanel.Path), "a template without ranges still uses the cache")
		_, cached := patched.decisions.Load(tomcatPanel.Path)
		require.True(t, cached)
		_, cached = patched.decisions.Load(tomcatCVE.Path)
		require.False(t, cached, "a version-dependent decision is never stored")
	}
}
