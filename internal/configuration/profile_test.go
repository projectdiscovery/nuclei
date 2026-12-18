package configuration

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	catalogconfig "github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestProcessInlineSecretsFromProfile(t *testing.T) {
	t.Run("profile with inline secrets", func(t *testing.T) {
		profileContent := `
secrets:
  static:
    - type: header
      domains:
        - api.example.com
      headers:
        - key: x-api-key
          value: test-key-123
`
		tmpFile, err := os.CreateTemp(t.TempDir(), "test-profile-*.yaml")
		if err != nil {
			t.Fatalf("could not create temp file: %v", err)
		}
		if _, err := tmpFile.WriteString(profileContent); err != nil {
			t.Fatalf("could not write profile: %v", err)
		}
		_ = tmpFile.Close()

		opts := &types.Options{}
		tempDir, err := processInlineSecretsFromProfile(tmpFile.Name(), opts)
		if err != nil {
			t.Fatalf("processInlineSecretsFromProfile failed: %v", err)
		}
		defer func() {
			_ = os.RemoveAll(tempDir)
		}()

		if len(opts.SecretsFile) != 1 {
			t.Fatalf("expected 1 secrets file, got %d", len(opts.SecretsFile))
		}

		secretsPath := opts.SecretsFile[0]
		if filepath.Base(secretsPath) != "inline-secrets.yaml" {
			t.Errorf("secrets file name = %q, want inline-secrets.yaml", filepath.Base(secretsPath))
		}

		data, err := os.ReadFile(secretsPath)
		if err != nil {
			t.Fatalf("could not read generated secrets file: %v", err)
		}

		content := string(data)
		if !strings.Contains(content, "x-api-key") {
			t.Errorf("secrets file should contain header key, got:\n%s", content)
		}
		if !strings.Contains(content, "test-key-123") {
			t.Errorf("secrets file should contain header value, got:\n%s", content)
		}
		if !strings.Contains(content, "api.example.com") {
			t.Errorf("secrets file should contain domain, got:\n%s", content)
		}
	})

	t.Run("profile without secrets", func(t *testing.T) {
		profileContent := `
severity:
  - critical
  - high
`
		tmpFile, err := os.CreateTemp(t.TempDir(), "test-profile-*.yaml")
		if err != nil {
			t.Fatalf("could not create temp file: %v", err)
		}
		if _, err := tmpFile.WriteString(profileContent); err != nil {
			t.Fatalf("could not write profile: %v", err)
		}
		if err := tmpFile.Close(); err != nil {
			t.Fatalf("could not close temp file: %v", err)
		}

		opts := &types.Options{}
		tempDir, err := processInlineSecretsFromProfile(tmpFile.Name(), opts)
		if err != nil {
			t.Fatalf("processInlineSecretsFromProfile should not fail: %v", err)
		}

		if tempDir != "" {
			t.Errorf("expected no temporary directory for profile without secrets, got %s", tempDir)
		}

		if len(opts.SecretsFile) != 0 {
			t.Errorf("expected 0 secrets files for profile without secrets, got %d", len(opts.SecretsFile))
		}
	})

	t.Run("nonexistent profile", func(t *testing.T) {
		opts := &types.Options{}
		_, err := processInlineSecretsFromProfile(filepath.Join(t.TempDir(), "nonexistent.yaml"), opts)
		if err == nil {
			t.Error("expected error for nonexistent file")
		}
	})

	t.Run("does not follow a shared temporary directory symlink", func(t *testing.T) {
		tempRoot := t.TempDir()
		t.Setenv("TMPDIR", tempRoot)
		t.Setenv("TMP", tempRoot)
		t.Setenv("TEMP", tempRoot)

		victimDir := filepath.Join(tempRoot, "victim")
		if err := os.Mkdir(victimDir, 0o755); err != nil {
			t.Fatalf("create victim directory: %v", err)
		}
		before, err := os.Stat(victimDir)
		if err != nil {
			t.Fatalf("stat victim directory before processing: %v", err)
		}

		sharedPath := filepath.Join(tempRoot, "nuclei-secrets")
		if err := os.Symlink(victimDir, sharedPath); err != nil {
			t.Skipf("create directory symlink: %v", err)
		}

		profilePath := filepath.Join(t.TempDir(), "profile.yaml")
		writeConfigFile(t, profilePath, "secrets:\n  static: []\n")
		opts := &types.Options{}
		tempDir, err := processInlineSecretsFromProfile(profilePath, opts)
		if err != nil {
			t.Fatalf("process inline secrets: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(tempDir) })

		if tempDir == sharedPath {
			t.Fatalf("inline secrets used shared path %q", sharedPath)
		}
		if got := filepath.Dir(opts.SecretsFile[0]); got != tempDir {
			t.Fatalf("inline secrets file directory = %q, want %q", got, tempDir)
		}
		after, err := os.Stat(victimDir)
		if err != nil {
			t.Fatalf("stat victim directory after processing: %v", err)
		}
		if before.Mode().Perm() != after.Mode().Perm() {
			t.Fatalf("victim directory mode changed from %o to %o", before.Mode().Perm(), after.Mode().Perm())
		}
	})
}

func TestInlineTargetsParsing(t *testing.T) {
	t.Run("multiline list key treated as inline targets", func(t *testing.T) {
		opts := &types.Options{
			TargetsFilePath: "example.com\ntest.com\nscanme.sh\n",
		}

		if strings.Contains(opts.TargetsFilePath, "\n") {
			inlineTargets := strings.Split(strings.TrimSpace(opts.TargetsFilePath), "\n")
			for _, target := range inlineTargets {
				target = strings.TrimSpace(target)
				if target != "" && !strings.HasPrefix(target, "#") {
					opts.Targets = append(opts.Targets, target)
				}
			}
			opts.TargetsFilePath = ""
		}

		if len(opts.Targets) != 3 {
			t.Fatalf("expected 3 targets, got %d: %v", len(opts.Targets), opts.Targets)
		}
		if opts.Targets[0] != "example.com" {
			t.Errorf("expected first target 'example.com', got '%s'", opts.Targets[0])
		}
		if opts.Targets[1] != "test.com" {
			t.Errorf("expected second target 'test.com', got '%s'", opts.Targets[1])
		}
		if opts.Targets[2] != "scanme.sh" {
			t.Errorf("expected third target 'scanme.sh', got '%s'", opts.Targets[2])
		}
		if opts.TargetsFilePath != "" {
			t.Errorf("TargetsFilePath should be cleared, got '%s'", opts.TargetsFilePath)
		}
	})

	t.Run("single line list key remains as file path", func(t *testing.T) {
		opts := &types.Options{
			TargetsFilePath: "/path/to/targets.txt",
		}

		if strings.Contains(opts.TargetsFilePath, "\n") {
			t.Error("single-line path should not be treated as inline targets")
		}

		if opts.TargetsFilePath != "/path/to/targets.txt" {
			t.Errorf("file path should remain unchanged, got '%s'", opts.TargetsFilePath)
		}
	})

	t.Run("inline targets with comments and blank lines", func(t *testing.T) {
		opts := &types.Options{
			TargetsFilePath: "example.com\n# this is a comment\n\ntest.com\n",
		}

		if strings.Contains(opts.TargetsFilePath, "\n") {
			inlineTargets := strings.Split(strings.TrimSpace(opts.TargetsFilePath), "\n")
			for _, target := range inlineTargets {
				target = strings.TrimSpace(target)
				if target != "" && !strings.HasPrefix(target, "#") {
					opts.Targets = append(opts.Targets, target)
				}
			}
			opts.TargetsFilePath = ""
		}

		if len(opts.Targets) != 2 {
			t.Fatalf("expected 2 targets (comments/blanks filtered), got %d: %v", len(opts.Targets), opts.Targets)
		}
	})

	t.Run("targets-inline key", func(t *testing.T) {
		opts := &types.Options{
			InlineTargetsList: "host1.com\nhost2.com\nhost3.com",
		}

		if opts.InlineTargetsList != "" {
			inlineTargets := strings.Split(strings.TrimSpace(opts.InlineTargetsList), "\n")
			for _, target := range inlineTargets {
				target = strings.TrimSpace(target)
				if target != "" && !strings.HasPrefix(target, "#") {
					opts.Targets = append(opts.Targets, target)
				}
			}
		}

		if len(opts.Targets) != 3 {
			t.Fatalf("expected 3 targets from targets-inline, got %d", len(opts.Targets))
		}
	})
}

func TestInlineSecretsFileFormat(t *testing.T) {
	// Verify the generated secrets file has the correct YAML structure
	// that matches what authx.GetAuthDataFromYAML expects
	profileContent := `
secrets:
  static:
    - type: header
      domains:
        - api.example.com
      headers:
        - key: Authorization
          value: Bearer test-token
  dynamic:
    - template: oauth-flow.yaml
      variables:
        - key: username
          value: testuser
      type: cookie
      domains:
        - auth.example.com
`
	tmpFile, err := os.CreateTemp(t.TempDir(), "test-secrets-*.yaml")
	if err != nil {
		t.Fatalf("could not create temp file: %v", err)
	}
	if _, err := tmpFile.WriteString(profileContent); err != nil {
		t.Fatalf("could not write profile: %v", err)
	}
	if err := tmpFile.Close(); err != nil {
		t.Fatalf("could not close temp file: %v", err)
	}

	opts := &types.Options{}
	tempDir, err := processInlineSecretsFromProfile(tmpFile.Name(), opts)
	if err != nil {
		t.Fatalf("processInlineSecretsFromProfile failed: %v", err)
	}
	defer func() {
		_ = os.RemoveAll(tempDir)
	}()

	data, err := os.ReadFile(opts.SecretsFile[0])
	if err != nil {
		t.Fatalf("could not read secrets file: %v", err)
	}

	content := string(data)
	// The secrets section should contain static and dynamic at root level,
	// matching the Authx struct yaml tags
	if !strings.Contains(content, "static:") {
		t.Errorf("secrets file should have 'static:' key for Authx compatibility, got:\n%s", content)
	}
	if !strings.Contains(content, "dynamic:") {
		t.Errorf("secrets file should have 'dynamic:' key for Authx compatibility, got:\n%s", content)
	}
}

func TestApplyProfileParsesInlineTargets(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "profile.yaml")
	writeConfigFile(t, profilePath, "severity: [high]\n")
	options := &types.Options{
		InlineTargetsList: "inline.example\n# comment\n",
		TargetsFilePath:   "list.example\n\nsecond.example\n",
	}

	tempSecretsDir, err := ApplyProfile(profilePath, options)
	if err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	if tempSecretsDir != "" {
		t.Fatalf("temporary secrets directory = %q, want empty", tempSecretsDir)
	}
	want := []string{"inline.example", "list.example", "second.example"}
	if strings.Join(options.Targets, ",") != strings.Join(want, ",") {
		t.Fatalf("targets = %v, want %v", options.Targets, want)
	}
	if options.TargetsFilePath != "" {
		t.Fatalf("targets file path = %q, want empty", options.TargetsFilePath)
	}
}

func TestResolveProfilePathByID(t *testing.T) {
	templatesDir := t.TempDir()
	profilePath := filepath.Join(templatesDir, "profiles", "nested", "recommended.yaml")
	writeConfigFile(t, profilePath, "severity: [high]\n")

	got, err := ResolveProfilePath("recommended", templatesDir)
	if err != nil {
		t.Fatalf("resolve profile ID: %v", err)
	}
	if got != profilePath {
		t.Fatalf("profile path = %q, want %q", got, profilePath)
	}
}

func TestTemplatesDirectoryOverridePrecedence(t *testing.T) {
	dir := t.TempDir()
	envDir := filepath.Join(dir, "environment")
	flagDir := filepath.Join(dir, "flag")
	t.Setenv(catalogconfig.NucleiTemplatesDirEnv, envDir)

	got, overridden := TemplatesDirectoryOverride(&types.Options{NewTemplatesDirectory: flagDir})
	if !overridden {
		t.Fatal("flag template directory was not reported as an override")
	}
	want, err := filepath.Abs(flagDir)
	if err != nil {
		t.Fatalf("resolve expected path: %v", err)
	}
	if got != want {
		t.Fatalf("template directory = %q, want flag path %q", got, want)
	}
}

// TestResolveProfilePath pins every form ResolveProfilePath accepts, so the
// resolution order is stated in one place: an ID, a path under the profiles
// directory at any depth, a plain relative path, a path in the working
// directory and an absolute path.
func TestResolveProfilePath(t *testing.T) {
	templatesDir := t.TempDir()
	profilesDir := filepath.Join(templatesDir, "profiles")

	flat := filepath.Join(profilesDir, "flat.yaml")
	nested := filepath.Join(profilesDir, "nested", "recommended.yaml")
	deep := filepath.Join(profilesDir, "nested", "deeper", "recommended.yml")
	bareName := filepath.Join(profilesDir, "nested", "bare")
	for _, path := range []string{flat, nested, deep, bareName} {
		writeConfigFile(t, path, "severity: [high]\n")
	}

	absolute := filepath.Join(t.TempDir(), "absolute-profile.yaml")
	writeConfigFile(t, absolute, "severity: [high]\n")

	tests := []struct {
		name  string
		given string
		want  string
	}{
		{
			name:  "id",
			given: "flat",
			want:  flat,
		},
		{
			name:  "id in a nested directory",
			given: "recommended",
			want:  nested,
		},
		{
			name:  "profiles path",
			given: filepath.Join("profiles", "flat.yaml"),
			want:  flat,
		},
		{
			name:  "profiles path in a subdirectory",
			given: filepath.Join("profiles", "nested", "recommended.yaml"),
			want:  nested,
		},
		{
			name:  "dotted profiles path",
			given: "./" + filepath.Join("profiles", "nested", "recommended.yaml"),
			want:  nested,
		},
		{
			name:  "file name without a directory",
			given: "flat.yaml",
			want:  flat,
		},
		{
			name:  "relative path without an extension",
			given: filepath.Join("nested", "bare"),
			want:  bareName,
		},
		{
			name:  "absolute path",
			given: absolute,
			want:  absolute,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveProfilePath(test.given, templatesDir)
			if err != nil {
				t.Fatalf("resolve profile %q: %v", test.given, err)
			}
			if got != test.want {
				t.Fatalf("profile %q resolved to %q, want %q", test.given, got, test.want)
			}
		})
	}

	t.Run("unknown id", func(t *testing.T) {
		_, err := ResolveProfilePath("missing-profile", templatesDir)
		if err == nil {
			t.Fatal("unknown profile ID resolved")
		}
		if !strings.Contains(err.Error(), "is not a profile ID or profile path") {
			t.Fatalf("error = %v, want it to name the unknown profile ID", err)
		}
	})

	t.Run("unknown id is not read as a path", func(t *testing.T) {
		dir := t.TempDir()
		writeConfigFile(t, filepath.Join(dir, "Makefile"), "severity: [high]\n")
		t.Chdir(dir)

		// a bare name is an ID, so a target line naming a file that happens to
		// sit in the working directory must not load it as a profile
		if _, err := ResolveProfilePath("Makefile", templatesDir); err == nil {
			t.Fatal("unknown profile ID resolved to a file in the working directory")
		}
	})

	t.Run("unknown path", func(t *testing.T) {
		missing := filepath.Join(profilesDir, "nested", "missing.yaml")
		_, err := ResolveProfilePath(filepath.Join("nested", "missing.yaml"), templatesDir)
		if err == nil {
			t.Fatal("missing profile file resolved")
		}
		// The error quotes the path it tried, and %q doubles a Windows
		// separator, so the comparison quotes the path the same way.
		if want := strconv.Quote(missing); !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want it to name %s", err, want)
		}
	})

	t.Run("empty value", func(t *testing.T) {
		_, err := ResolveProfilePath("", templatesDir)
		if err == nil {
			t.Fatal("empty profile value resolved")
		}
		if !strings.Contains(err.Error(), "profile is empty") {
			t.Fatalf("error = %v, want it to name the empty profile", err)
		}
	})

	t.Run("directory is not a profile", func(t *testing.T) {
		if _, err := ResolveProfilePath("profiles", templatesDir); err == nil {
			t.Fatal("profiles directory resolved as a profile file")
		}
	})

	t.Run("file in the working directory", func(t *testing.T) {
		dir := t.TempDir()
		local := filepath.Join(dir, "local-profile.yaml")
		writeConfigFile(t, local, "severity: [high]\n")
		t.Chdir(dir)

		got, err := ResolveProfilePath("local-profile.yaml", templatesDir)
		if err != nil {
			t.Fatalf("resolve working directory profile: %v", err)
		}
		if got != local {
			t.Fatalf("profile resolved to %q, want %q", got, local)
		}
	})

	t.Run("profiles path in the working directory", func(t *testing.T) {
		dir := t.TempDir()
		local := filepath.Join(dir, "profiles", "custom.yaml")
		writeConfigFile(t, local, "severity: [high]\n")
		// the templates root holds a profile of the same name, which must not win
		writeConfigFile(t, filepath.Join(profilesDir, "custom.yaml"), "severity: [low]\n")
		t.Chdir(dir)

		got, err := ResolveProfilePath(filepath.Join("profiles", "custom.yaml"), templatesDir)
		if err != nil {
			t.Fatalf("resolve working directory profile: %v", err)
		}
		if got != local {
			t.Fatalf("profile resolved to %q, want %q", got, local)
		}
	})

	t.Run("missing profiles directory", func(t *testing.T) {
		_, err := ResolveProfilePath("missing", t.TempDir())
		if err == nil {
			t.Fatal("profile ID resolved without a profiles directory")
		}
		if !strings.Contains(err.Error(), "is not a profile ID or profile path") {
			t.Fatalf("error = %v, want it to name the unknown profile ID", err)
		}
	})

	t.Run("directory path is not a profile", func(t *testing.T) {
		_, err := ResolveProfilePath(filepath.Join("profiles", "nested"), templatesDir)
		if err == nil {
			t.Fatal("nested profiles directory resolved as a profile file")
		}
	})

	t.Run("id resolves a symlink to a file", func(t *testing.T) {
		target := filepath.Join(templatesDir, "linked-target.yaml")
		writeConfigFile(t, target, "severity: [high]\n")
		link := filepath.Join(profilesDir, "linked.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("create symlink: %v", err)
		}

		got, err := ResolveProfilePath("linked", templatesDir)
		if err != nil {
			t.Fatalf("resolve linked profile: %v", err)
		}
		if got != link {
			t.Fatalf("profile resolved to %q, want %q", got, link)
		}
	})

	t.Run("id rejects a symlink to a directory", func(t *testing.T) {
		target := filepath.Join(templatesDir, "linked-dir")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatalf("create directory: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(profilesDir, "dirlink.yaml")); err != nil {
			t.Skipf("create symlink: %v", err)
		}

		if _, err := ResolveProfilePath("dirlink", templatesDir); err == nil {
			t.Fatal("profile ID resolved to a symlink to a directory")
		}
	})

	t.Run("id skips an invalid symlink for a deeper profile", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(t *testing.T) string
		}{
			{
				name: "dangling symlink",
				setup: func(t *testing.T) string {
					return filepath.Join(t.TempDir(), "missing.yaml")
				},
			},
			{
				name: "symlink to a directory",
				setup: func(t *testing.T) string {
					return t.TempDir()
				},
			},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				profilesDir := filepath.Join(dir, "profiles")
				valid := filepath.Join(profilesDir, "archive", "foo.yaml")
				writeConfigFile(t, valid, "severity: [high]\n")
				if err := os.Symlink(test.setup(t), filepath.Join(profilesDir, "foo.yaml")); err != nil {
					t.Skipf("create symlink: %v", err)
				}

				got, err := ResolveProfilePath("foo", dir)
				if err != nil {
					t.Fatalf("resolve profile ID: %v", err)
				}
				if got != valid {
					t.Fatalf("profile resolved to %q, want %q", got, valid)
				}
			})
		}
	})
}

func TestResolveProfileIDStopsAfterRootMatch(t *testing.T) {
	root := t.TempDir()
	profiles := filepath.Join(root, "profiles")
	locked := filepath.Join(profiles, "zzz")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	flat := filepath.Join(profiles, "flat.yaml")
	if err := os.WriteFile(flat, []byte("tags: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Skipf("could not set restrictive directory permissions: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	got, err := ResolveProfilePath("flat", root)
	if err != nil || got != flat {
		t.Fatalf("ResolveProfilePath(flat) = %q, %v; want %q", got, err, flat)
	}
}

func TestResolveProfileIDPrunesDirectoriesThatCannotBeatNestedMatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		blocked string
		rootWin bool
	}{
		{name: "deeper descendant", blocked: filepath.Join("a", "zzz")},
		{name: "equally deep sibling", blocked: "b"},
		{name: "later root match still wins", blocked: "b", rootWin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			profiles := filepath.Join(root, "profiles")
			nested := filepath.Join(profiles, "a", "flat.yaml")
			blocked := filepath.Join(profiles, tc.blocked)
			for _, dir := range []string{filepath.Dir(nested), blocked} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			want := nested
			if tc.rootWin {
				want = filepath.Join(profiles, "flat.yaml")
			}
			for _, path := range []string{nested, want} {
				if err := os.WriteFile(path, []byte("tags: test\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(blocked, 0); err != nil {
				t.Skipf("could not set restrictive directory permissions: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(blocked, 0o700) })
			if _, err := os.ReadDir(blocked); err == nil {
				t.Skip("directory permissions are not enforced for this user")
			}

			got, err := ResolveProfilePath("flat", root)
			if err != nil || got != want {
				t.Fatalf("ResolveProfilePath(flat) = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestResolveProfileIDKeepsDeepMatchBeforeUnreadableSibling(t *testing.T) {
	root := t.TempDir()
	profiles := filepath.Join(root, "profiles")
	deep := filepath.Join(profiles, "archive", "2024", "foo.yaml")
	writeConfigFile(t, deep, "tags: test\n")
	locked := filepath.Join(profiles, "private")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Skipf("could not set restrictive directory permissions: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	got, err := ResolveProfilePath("foo", root)
	if err != nil || got != deep {
		t.Fatalf("ResolveProfilePath(foo) = %q, %v; want %q", got, err, deep)
	}
}

func TestResolveProfileIDFollowsSymlinkedProfilesDir(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real-profiles")
	profile := filepath.Join(target, "foo.yaml")
	writeConfigFile(t, profile, "tags: test\n")
	link := filepath.Join(root, "profiles")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create profiles directory symlink: %v", err)
	}

	got, err := ResolveProfilePath("foo", root)
	want := filepath.Join(link, "foo.yaml")
	if err != nil || got != want {
		t.Fatalf("ResolveProfilePath(foo) = %q, %v; want %q", got, err, want)
	}
}

func TestResolveProfileIDFindsShallowerSiblingAfterDeepMatch(t *testing.T) {
	root := t.TempDir()
	profiles := filepath.Join(root, "profiles")
	deep := filepath.Join(profiles, "a", "deep", "foo.yaml")
	shallow := filepath.Join(profiles, "b", "foo.yaml")
	writeConfigFile(t, deep, "tags: test\n")
	writeConfigFile(t, shallow, "tags: test\n")

	got, err := ResolveProfilePath("foo", root)
	if err != nil || got != shallow {
		t.Fatalf("ResolveProfilePath(foo) = %q, %v; want %q", got, err, shallow)
	}
}

func TestResolveProfileIDFindsShallowerMatchAfterUnreadableSibling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		locked  string
		shallow string
	}{
		{name: "later root sibling", locked: "private", shallow: "z"},
		{name: "next sibling", locked: "b", shallow: "c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			profiles := filepath.Join(root, "profiles")
			deep := filepath.Join(profiles, "a", "deep", "foo.yaml")
			writeConfigFile(t, deep, "tags: test\n")
			shallow := filepath.Join(profiles, tc.shallow, "foo.yaml")
			writeConfigFile(t, shallow, "tags: test\n")
			locked := filepath.Join(profiles, tc.locked)
			if err := os.MkdirAll(locked, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(locked, 0); err != nil {
				t.Skipf("could not set restrictive directory permissions: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
			if _, err := os.ReadDir(locked); err == nil {
				t.Skip("directory permissions are not enforced for this user")
			}

			got, err := ResolveProfilePath("foo", root)
			if err != nil || got != shallow {
				t.Fatalf("ResolveProfilePath(foo) = %q, %v; want %q", got, err, shallow)
			}
		})
	}
}

func TestResolveProfileIDSkipsAnUnreadableDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rootMatch bool
		deep      bool
	}{
		{name: "a shallower match behind the unreadable directory", rootMatch: true, deep: true},
		{name: "a deeper match with nothing shallower", deep: true},
		{name: "no match found before the unreadable directory", rootMatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			profiles := filepath.Join(root, "profiles")
			blocked := filepath.Join(profiles, "a")
			if err := os.MkdirAll(blocked, 0o700); err != nil {
				t.Fatal(err)
			}
			want := filepath.Join(profiles, "flat.yaml")
			if tc.deep {
				deep := filepath.Join(profiles, "z", "deep", "flat.yaml")
				if err := os.MkdirAll(filepath.Dir(deep), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(deep, []byte("tags: test\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				want = deep
			}
			if tc.rootMatch {
				want = filepath.Join(profiles, "flat.yaml")
				if err := os.WriteFile(want, []byte("tags: test\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(blocked, 0); err != nil {
				t.Skipf("could not set restrictive directory permissions: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(blocked, 0o700) })
			if _, err := os.ReadDir(blocked); err == nil {
				t.Skip("directory permissions are not enforced for this user")
			}

			got, err := ResolveProfilePath("flat", root)
			if err != nil || got != want {
				t.Fatalf("ResolveProfilePath(flat) = %q, %v; want %q", got, err, want)
			}
		})
	}
}
