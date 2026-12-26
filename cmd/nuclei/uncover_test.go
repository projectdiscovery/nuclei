package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

const uncoverEngineChildEnv = "NUCLEI_UNCOVER_ENGINE_CHILD"

// -ue takes a comma-separated list of engines, like uncover's own -e.
func TestUncoverEngineCommaSeparated(t *testing.T) {
	if os.Getenv(uncoverEngineChildEnv) == "1" {
		options = &types.Options{Logger: gologger.DefaultLogger}
		os.Args = []string{os.Args[0], "-ue", "shodan-idb,FOFA", "-ue", "censys", "-disable-update-check"}
		readConfig()
		fmt.Printf("engines=%s\n", strings.Join(options.UncoverEngine, "|"))
		os.Exit(0)
	}

	root := t.TempDir()
	tempRoot := filepath.Join(root, "tmp")
	require.NoError(t, os.Mkdir(tempRoot, 0o700))

	cmd := exec.Command(os.Args[0], "-test.run=^TestUncoverEngineCommaSeparated$", "-test.count=1")
	cmd.Env = isolatedNucleiStorageEnv(root, tempRoot, uncoverEngineChildEnv+"=1")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	require.Contains(t, string(output), "engines=shodan-idb|fofa|censys\n")
}
