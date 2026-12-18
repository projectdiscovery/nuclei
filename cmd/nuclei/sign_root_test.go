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
	nested := filepath.Join(templateDir, "helpers")
	require.NoError(t, os.Mkdir(nested, 0o700))
	nestedFile := filepath.Join(nested, "not-a-template.yaml")
	require.NoError(t, os.WriteFile(nestedFile, []byte("not: [yaml\n"), 0o600))

	keyDir, err := filepath.Abs(filepath.Join("..", "..", "pkg", "templates", "signer", "testdata"))
	require.NoError(t, err)
	tmp := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSignResolvesAnExplicitRelativeRoot$", "-test.count=1")
	cmd.Dir = root
	cmd.Env = isolatedNucleiStorageEnv(root, tmp, childEnv+"=1",
		"NUCLEI_USER_CERTIFICATE="+filepath.Join(keyDir, "ci.crt"),
		"NUCLEI_USER_PRIVATE_KEY="+filepath.Join(keyDir, "ci-private-key.pem"))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	signed, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	require.Contains(t, string(signed), "# digest: ", "the explicitly selected template was not signed")
	ignored, err := os.ReadFile(nestedFile)
	require.NoError(t, err)
	require.Equal(t, "not: [yaml\n", string(ignored))
}
