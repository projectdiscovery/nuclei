package customtemplates

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestSafeProjectOutputPathRejectsTraversal(t *testing.T) {
	location := t.TempDir()

	cases := []struct {
		name        string
		projectPath string
	}{
		{"parent traversal", "../etc"},
		{"deep traversal", "a/b/../../../etc"},
		{"empty base loop via dotdot", ".."},
		{"absolute escape via dotdot", "../" + filepath.Base(location) + "-evil"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := safeProjectOutputPath(location, tc.projectPath)
			require.Error(t, err, "expected %q to be rejected", tc.projectPath)
		})
	}
}

func TestSafeProjectOutputPathAllowsExpectedShape(t *testing.T) {
	location := t.TempDir()
	projectPath := "owner-foo/repo-bar"
	got, err := safeProjectOutputPath(location, projectPath)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(location, projectPath), got)
}

func TestSafeProjectFileOutputPathPreservesNestedStructure(t *testing.T) {
	projectDir := t.TempDir()

	// Two files in different subdirectories with the same basename must
	// resolve to two different output paths so they don't clobber each other
	// (regression test for the previous flatten-via-basename behaviour).
	pathA := "alpha/template.yaml"
	pathB := "beta/template.yaml"

	gotA, err := safeProjectFileOutputPath(projectDir, pathA)
	require.NoError(t, err)
	gotB, err := safeProjectFileOutputPath(projectDir, pathB)
	require.NoError(t, err)
	require.NotEqual(t, gotA, gotB, "nested files with identical basenames must not collide")

	require.Equal(t, filepath.Join(projectDir, "alpha", "template.yaml"), gotA)
	require.Equal(t, filepath.Join(projectDir, "beta", "template.yaml"), gotB)
}

func TestSafeProjectFileOutputPathRejectsTraversal(t *testing.T) {
	projectDir := t.TempDir()

	cases := []string{
		"../escape.yaml",
		"sub/../../escape.yaml",
		"sub/sub2/../../../escape.yaml",
	}
	for _, c := range cases {
		t.Run(c, func(t *testing.T) {
			_, err := safeProjectFileOutputPath(projectDir, c)
			require.Error(t, err)
		})
	}
}

func TestGitLabDownloadContinuesAfterFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch p := r.URL.EscapedPath(); {
		case p == "/api/v4/projects/2":
			_, _ = fmt.Fprint(w, `{"id":2,"name":"b","path_with_namespace":"team/b","default_branch":"main"}`)
		case strings.HasSuffix(p, "/projects/2/repository/tree"):
			_, _ = fmt.Fprint(w, `[{"type":"blob","path":"gone.yaml"},{"type":"blob","path":"ok.yaml"}]`)
		case strings.Contains(p, "/projects/2/repository/files/ok"):
			_, _ = fmt.Fprintf(w, `{"file_name":"ok.yaml","content":%q}`, base64.StdEncoding.EncodeToString([]byte("id: ok")))
		default: // project 1 and gone.yaml
			http.Error(w, `{"message":"404 Not found"}`, http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := gitlab.NewClient("", gitlab.WithBaseURL(server.URL))
	require.NoError(t, err)
	previous := config.DefaultConfig.CustomGitLabTemplatesDirectory
	t.Cleanup(func() { config.DefaultConfig.CustomGitLabTemplatesDirectory = previous })

	for name, projectIDs := range map[string][]int{"missing project": {1, 2}, "missing file": {2}} {
		t.Run(name, func(t *testing.T) {
			config.DefaultConfig.CustomGitLabTemplatesDirectory = t.TempDir()
			(&customTemplateGitLabRepo{gitLabClient: client, projectIDs: projectIDs}).Download(context.Background())
			require.FileExists(t, filepath.Join(config.DefaultConfig.CustomGitLabTemplatesDirectory, "team", "b", "ok.yaml"))
		})
	}
}
