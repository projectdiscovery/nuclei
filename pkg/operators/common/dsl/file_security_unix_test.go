//go:build unix

package dsl

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestFileHelperDeniesFifo(t *testing.T) {
	_, templatesDir, templatePath := setupFileHelperSandbox(t)
	templateDir := filepath.Dir(templatePath)
	fifoPath := filepath.Join(templateDir, "pipe.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

	ctx := &FileLoadContext{
		Options:      &types.Options{},
		TemplatePath: templatePath,
		Catalog:      disk.NewCatalog(templatesDir),
	}

	type evalResult struct {
		got string
		err error
	}
	done := make(chan evalResult, 1)
	go func() {
		got, err := evalFile(t, ctx, `file("pipe.fifo")`, nil)
		done <- evalResult{got: got, err: err}
	}()

	select {
	case result := <-done:
		require.Error(t, result.err)
		require.Contains(t, result.err.Error(), "not a regular file")
	case <-time.After(5 * time.Second):
		t.Fatal("file() blocked opening FIFO")
	}
}
