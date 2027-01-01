package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSignResolvesAnExplicitRelativeRoot(t *testing.T) {
	const childEnv = "NUCLEI_SIGN_RELATIVE_ROOT_CHILD"
	if os.Getenv(childEnv) == "1" {
		os.Args = []string{os.Args[0], "-sign", "-t", filepath.Join("helpers", "http"), "-nc", "-disable-update-check"}
		main()
		return
	}

	for _, tc := range []struct {
		name       string
		directory  string
		unreadable bool
		wantError  bool
	}{
		{name: "readable excluded directory", directory: "helpers"},
		{name: "unreadable excluded directory", directory: "HeLpErS", unreadable: true},
		{name: "unreadable eligible directory", directory: "zzz", unreadable: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSigningWalk(t, childEnv, tc.directory, tc.unreadable, tc.wantError)
		})
	}
}

func checkSigningWalk(t *testing.T, childEnv, directory string, unreadable, wantError bool) {
	t.Helper()
	root := t.TempDir()
	templateDir := filepath.Join(root, "helpers", "http")
	require.NoError(t, os.MkdirAll(templateDir, 0o700))
	templatePath := filepath.Join(templateDir, "good.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: sign-root
info:
  name: Sign relative root
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))
	nested := filepath.Join(templateDir, directory)
	require.NoError(t, os.Mkdir(nested, 0o700))
	nestedFile := filepath.Join(nested, "not-a-template.yaml")
	require.NoError(t, os.WriteFile(nestedFile, []byte("not: [yaml\n"), 0o600))
	if unreadable {
		if err := os.Chmod(nested, 0); err != nil {
			t.Skipf("could not set restrictive directory permissions: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(nested, 0o700) })
		if _, err := os.ReadDir(nested); err == nil {
			t.Skip("directory permissions are not enforced for this user")
		}
	}

	keyDir, err := filepath.Abs(filepath.Join("..", "..", "pkg", "templates", "signer", "testdata"))
	require.NoError(t, err)
	tmp := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSignResolvesAnExplicitRelativeRoot$", "-test.count=1")
	cmd.Dir = root
	cmd.Env = isolatedNucleiStorageEnv(root, tmp, childEnv+"=1",
		"NUCLEI_USER_CERTIFICATE="+filepath.Join(keyDir, "ci.crt"),
		"NUCLEI_USER_PRIVATE_KEY="+filepath.Join(keyDir, "ci-private-key.pem"))
	output, err := cmd.CombinedOutput()
	if wantError {
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr, "%s", output)
		require.NotZero(t, exitErr.ExitCode())
	} else {
		require.NoError(t, err, "%s", output)
	}
	if unreadable {
		require.NoError(t, os.Chmod(nested, 0o700))
	}
	signed, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	require.Contains(t, string(signed), "# digest: ", "the explicitly selected template was not signed")
	ignored, err := os.ReadFile(nestedFile)
	require.NoError(t, err)
	require.Equal(t, "not: [yaml\n", string(ignored))
}

// A root that is a symlink to a directory is signed through the link: the walk
// must descend into it, which it only does once the link is resolved.
func TestSignFollowsASymlinkedTemplateRoot(t *testing.T) {
	const childEnv = "NUCLEI_SIGN_SYMLINK_ROOT_CHILD"
	if os.Getenv(childEnv) == "1" {
		os.Args = []string{os.Args[0], "-sign", "-t", "link" + string(os.PathSeparator), "-nc", "-disable-update-check"}
		main()
		return
	}

	root := t.TempDir()
	templateDir := filepath.Join(root, "templates", "http")
	require.NoError(t, os.MkdirAll(templateDir, 0o700))
	templatePath := filepath.Join(templateDir, "good.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: sign-symlink-root
info:
  name: Sign through a symlinked root
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))
	if err := os.Symlink(filepath.Join(root, "templates"), filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink creation is not reliable on all runners: %v", err)
	}

	keyDir, err := filepath.Abs(filepath.Join("..", "..", "pkg", "templates", "signer", "testdata"))
	require.NoError(t, err)
	tmp := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSignFollowsASymlinkedTemplateRoot$", "-test.count=1")
	cmd.Dir = root
	cmd.Env = isolatedNucleiStorageEnv(root, tmp, childEnv+"=1",
		"NUCLEI_USER_CERTIFICATE="+filepath.Join(keyDir, "ci.crt"),
		"NUCLEI_USER_PRIVATE_KEY="+filepath.Join(keyDir, "ci-private-key.pem"))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)

	signed, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	require.Contains(t, string(signed), "# digest: ", "the template behind the symlinked root was not signed")
}

// runSignChild runs the test binary in a child process under root, with the
// signer keys in the environment, and returns its combined output. The child
// test sets the flags it signs with itself.
func runSignChild(t *testing.T, root, childEnv, testName string) ([]byte, error) {
	t.Helper()
	keyDir, err := filepath.Abs(filepath.Join("..", "..", "pkg", "templates", "signer", "testdata"))
	require.NoError(t, err)
	tmp := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+testName+"$", "-test.count=1")
	cmd.Dir = root
	cmd.Env = isolatedNucleiStorageEnv(root, tmp, childEnv+"=1",
		"NUCLEI_USER_CERTIFICATE="+filepath.Join(keyDir, "ci.crt"),
		"NUCLEI_USER_PRIVATE_KEY="+filepath.Join(keyDir, "ci-private-key.pem"))
	return cmd.CombinedOutput()
}

// A file root keeps the path that was selected, so a template reached through a
// link named .yaml is still signed: resolving the link would change the name the
// extension filter reads.
func TestSignKeepsAFileAliasRoot(t *testing.T) {
	const childEnv = "NUCLEI_SIGN_FILE_ALIAS_CHILD"
	if os.Getenv(childEnv) == "1" {
		os.Args = []string{os.Args[0], "-sign", "-t", "alias.yaml", "-nc", "-disable-update-check"}
		main()
		return
	}

	root := t.TempDir()
	payload := filepath.Join(root, "payload.txt")
	require.NoError(t, os.WriteFile(payload, []byte(`id: sign-file-alias
info:
  name: Sign through a file alias
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))
	if err := os.Symlink(payload, filepath.Join(root, "alias.yaml")); err != nil {
		t.Skipf("symlink creation is not reliable on all runners: %v", err)
	}

	output, err := runSignChild(t, root, childEnv, "TestSignKeepsAFileAliasRoot")
	require.NoError(t, err, "%s", output)
	signed, err := os.ReadFile(payload)
	require.NoError(t, err)
	require.Contains(t, string(signed), "# digest: ", "the template behind the file alias was not signed")
}

// A root that cannot be resolved is a failure, even when its name gives the
// extension filter nothing to sign: the run must not report success.
func TestSignFailsOnARootThatCannotBeResolved(t *testing.T) {
	const childEnv = "NUCLEI_SIGN_UNRESOLVED_ROOT_CHILD"
	if os.Getenv(childEnv) == "1" {
		os.Args = []string{os.Args[0], "-sign", "-t", "dangling", "-nc", "-disable-update-check"}
		main()
		return
	}

	root := t.TempDir()
	if err := os.Symlink(filepath.Join(root, "gone"), filepath.Join(root, "dangling")); err != nil {
		t.Skipf("symlink creation is not reliable on all runners: %v", err)
	}

	output, err := runSignChild(t, root, childEnv, "TestSignFailsOnARootThatCannotBeResolved")
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, "%s", output)
	require.NotZero(t, exitErr.ExitCode())
}
