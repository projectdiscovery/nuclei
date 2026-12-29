package types

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
)

func TestCopyPreservesPayloadRandomOrder(t *testing.T) {
	options := &Options{PayloadRandomOrder: true}
	if !options.Copy().PayloadRandomOrder {
		t.Fatal("Copy must preserve PayloadRandomOrder")
	}
}

func TestCopyPreservesPlanFile(t *testing.T) {
	options := &Options{PlanFile: "plan.jsonl", RunPlanFile: "run.jsonl"}
	if options.Copy().PlanFile != "plan.jsonl" {
		t.Fatal("Copy must preserve PlanFile, or an embedded caller loses plan mode")
	}
	if options.Copy().RunPlanFile != "run.jsonl" {
		t.Fatal("Copy must preserve RunPlanFile, or an embedded caller runs the whole scan")
	}
}

func TestToJSONMapRejectsKeysSharingAStringForm(t *testing.T) {
	metadata := map[string]interface{}{
		"labels": []interface{}{map[interface{}]interface{}{1: "int", 1.0: "float64"}},
	}
	if _, err := ToJSONMap(metadata); err == nil {
		t.Fatal("keys 1 and 1.0 must be rejected")
	}
}

func TestSetTemplateThreadsLimiterRejectsPartialPairs(t *testing.T) {
	options := &Options{}
	acquire := func(context.Context) error { return nil }
	release := func() {}

	options.SetTemplateThreadsLimiter(acquire, nil)
	if options.templateThreadAcquire != nil || options.templateThreadRelease != nil {
		t.Fatal("acquire-only limiter must be disabled")
	}

	options.SetTemplateThreadsLimiter(nil, release)
	if options.templateThreadAcquire != nil || options.templateThreadRelease != nil {
		t.Fatal("release-only limiter must be disabled")
	}

	options.SetTemplateThreadsLimiter(acquire, release)
	if options.templateThreadAcquire == nil || options.templateThreadRelease == nil {
		t.Fatal("complete limiter pair must be retained")
	}
}

func TestGetValidAbsPathAllowsExpectedHelperPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	templateDir := filepath.Join(home, "custom-templates")
	outsideHomeDir := t.TempDir()

	for _, dir := range []string{templatesDir, templateDir, filepath.Join(templateDir, "payloads")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	restoreTemplatesDir(t, templatesDir)

	templatePath := filepath.Join(templateDir, "template.yaml")
	if err := os.WriteFile(templatePath, []byte("id: allowed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideHomeTemplatePath := filepath.Join(outsideHomeDir, "template.yaml")
	if err := os.WriteFile(outsideHomeTemplatePath, []byte("id: allowed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name       string
		helperPath string
		template   string
	}{
		{
			name:       "configured templates directory",
			helperPath: filepath.Join(templatesDir, "payloads.txt"),
			template:   outsideHomeTemplatePath,
		},
		{
			name:       "same template directory under home",
			helperPath: filepath.Join(templateDir, "payloads.txt"),
			template:   templatePath,
		},
		{
			name:       "child directory under home",
			helperPath: filepath.Join(templateDir, "payloads", "payloads.txt"),
			template:   templatePath,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := os.WriteFile(testCase.helperPath, []byte("dummy\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			got, err := (&Options{}).GetValidAbsPath(testCase.helperPath, testCase.template)
			if err != nil {
				t.Fatalf("expected helper path %q to be allowed: %v", testCase.helperPath, err)
			}
			if got != testCase.helperPath {
				t.Fatalf("expected %q, got %q", testCase.helperPath, got)
			}
		})
	}
}

func TestGetValidAbsPathRejectsSiblingPrefixDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	siblingDir := filepath.Join(home, "nuclei-templates-evil")
	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}

	restoreTemplatesDir(t, templatesDir)

	helperPath := filepath.Join(siblingDir, "payloads.txt")
	if err := os.WriteFile(helperPath, []byte("dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := (&Options{}).GetValidAbsPath(helperPath, filepath.Join(templatesDir, "template.yaml"))
	if err == nil {
		t.Fatalf("expected sibling prefix helper path %q to be denied", helperPath)
	}
}

func TestGetValidAbsPathRejectsTemplateDirSymlinkToOutside(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on all Windows runners")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	outsideDir := filepath.Join(home, "outside")
	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	restoreTemplatesDir(t, templatesDir)

	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helperPath := filepath.Join(templatesDir, "linked-secret.txt")
	if err := os.Symlink(outsideFile, helperPath); err != nil {
		t.Fatal(err)
	}

	_, err := (&Options{}).GetValidAbsPath(helperPath, filepath.Join(templatesDir, "template.yaml"))
	if err == nil {
		t.Fatalf("expected helper symlink %q to outside file %q to be denied", helperPath, outsideFile)
	}
}

// TestGetValidAbsPathResolvesRelativeHelperAgainstTemplateDir locks in the
// rule-2 fix: a relative helper reference (e.g. "payloads.txt") must resolve
// against the template's own directory, not the process working directory.
// Before the fix, fileutil.CleanPath turned a bare "payloads.txt" into
// "<cwd>/payloads.txt", which made rule 2 effectively unreachable unless
// the process happened to be running from the template's directory.
func TestGetValidAbsPathResolvesRelativeHelperAgainstTemplateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	templateDir := filepath.Join(home, "custom-templates")
	for _, dir := range []string{templatesDir, templateDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	restoreTemplatesDir(t, templatesDir)

	templatePath := filepath.Join(templateDir, "template.yaml")
	if err := os.WriteFile(templatePath, []byte("id: rel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helperPath := filepath.Join(templateDir, "payloads.txt")
	if err := os.WriteFile(helperPath, []byte("dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Drive the test from a CWD that is unrelated to the template directory
	// so a CWD-based resolution would not hit the right file. With the fix,
	// the relative helper must still resolve under templateDir and pass
	// the sandbox checks.
	originalWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	unrelatedCwd := t.TempDir()
	if err := os.Chdir(unrelatedCwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(originalWd)
	})

	got, err := (&Options{}).GetValidAbsPath("payloads.txt", templatePath)
	if err != nil {
		t.Fatalf("expected relative helper to be allowed under templateDir: %v", err)
	}
	if got != helperPath {
		t.Fatalf("expected resolution under templateDir %q, got %q", helperPath, got)
	}
}

// TestGetValidAbsPathRejectsRelativeHelperEscapingTemplateDir ensures the
// new template-relative resolution does not become a traversal vector:
// "../outside.txt" still has to land inside the template's directory under
// home for rule 2 to apply.
func TestGetValidAbsPathRejectsRelativeHelperEscapingTemplateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	templateDir := filepath.Join(home, "custom-templates")
	for _, dir := range []string{templatesDir, templateDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	restoreTemplatesDir(t, templatesDir)

	templatePath := filepath.Join(templateDir, "template.yaml")
	if err := os.WriteFile(templatePath, []byte("id: esc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Plant a file ABOVE templateDir (still under home) so a successful
	// traversal would otherwise satisfy isHomeDir and rule 2.
	outsideHelper := filepath.Join(home, "outside.txt")
	if err := os.WriteFile(outsideHelper, []byte("dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := (&Options{}).GetValidAbsPath("../outside.txt", templatePath); err == nil {
		t.Fatalf("expected ../outside.txt to escape templateDir to be denied")
	}
}

func restoreTemplatesDir(t *testing.T, templatesDir string) {
	t.Helper()

	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetTemplatesDir(templatesDir)
	t.Cleanup(func() {
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})
}

func TestLoadHelperFileRejectsSymlinkToHardLink(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hardLink := filepath.Join(templatesDir, "hl.txt")
	if err := os.Link(outsideFile, hardLink); err != nil {
		t.Skipf("hard links not supported on this filesystem: %v", err)
	}
	symToHardLink := filepath.Join(templatesDir, "sym-hl.txt")
	if err := os.Symlink(hardLink, symToHardLink); err != nil {
		t.Skipf("symlinks not supported in this environment: %v", err)
	}

	normalFile := filepath.Join(templatesDir, "normal.txt")
	if err := os.WriteFile(normalFile, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symToNormal := filepath.Join(templatesDir, "sym-normal.txt")
	if err := os.Symlink(normalFile, symToNormal); err != nil {
		t.Fatal(err)
	}

	opts := &Options{}
	templatePath := filepath.Join(templatesDir, "tpl.yaml")

	for _, name := range []string{"hl.txt", "sym-hl.txt"} {
		rc, err := opts.LoadHelperFile(name, templatePath, nil)
		if rc != nil {
			_ = rc.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "denied (hard link)") {
			t.Fatalf("expected hard link denial for %q, got err=%v", name, err)
		}
	}

	rc, err := opts.LoadHelperFile("sym-normal.txt", templatePath, nil)
	if err != nil {
		t.Fatalf("expected symlink to normal regular file to succeed, got err=%v", err)
	}
	_ = rc.Close()
}

func TestLoadHelperFileRejectsAFileOverTheCap(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	templatePath := filepath.Join(templatesDir, "t.yaml")
	if err := os.WriteFile(templatePath, []byte("id: t\n"), 0o644); err != nil {
		t.Fatalf("write template: %v", err)
	}

	// a file past the cap a template names must be refused with an error that
	// says which file and which limit, not read into memory and not truncated
	over := filepath.Join(templatesDir, "over.js")
	f, err := os.Create(over)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := f.Truncate(MaxHelperFileSize + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	options := &Options{}
	if _, err := options.LoadHelperFile(over, templatePath, nil); err == nil {
		t.Fatal("a helper file past the cap must be refused")
	} else {
		for _, want := range []string{"over.js", "limit"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("the error must name %q, got %v", want, err)
			}
		}
	}

	// a file at the cap still loads, so the limit is a boundary and not a
	// blanket refusal of large wordlists
	at := filepath.Join(templatesDir, "at.js")
	g, err := os.Create(at)
	if err != nil {
		t.Fatalf("create at: %v", err)
	}
	if err := g.Truncate(MaxHelperFileSize); err != nil {
		t.Fatalf("truncate at: %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("close at: %v", err)
	}
	rc, err := options.LoadHelperFile(at, templatePath, nil)
	if err != nil {
		t.Fatalf("a helper file at the cap must load: %v", err)
	}
	_ = rc.Close()
}

func TestLoadHelperFileBoundsTheBytesItHandsOut(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	templatePath := filepath.Join(templatesDir, "t.yaml")
	if err := os.WriteFile(templatePath, []byte("id: t\n"), 0o644); err != nil {
		t.Fatalf("write template: %v", err)
	}

	// the size check reads the pathname at Stat time; the bytes are read later.
	// A file that grows in between must be refused at the limit rather than
	// handed out whole, and the refusal names the file.
	grown := filepath.Join(templatesDir, "grown.js")
	if err := os.WriteFile(grown, []byte("a"), 0o644); err != nil {
		t.Fatalf("write grown: %v", err)
	}
	options := &Options{}
	reader, err := options.LoadHelperFile(grown, templatePath, nil)
	if err != nil {
		t.Fatalf("a small helper file must load: %v", err)
	}
	defer func() { _ = reader.Close() }()

	if err := os.Truncate(grown, MaxHelperFileSize+1); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	_, err = io.ReadAll(reader)
	if err == nil {
		t.Fatal("a file that grew past the limit must be refused while it is read")
	}
	for _, want := range []string{"grown.js", "limit"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the error must name %q, got %v", want, err)
		}
	}
}
