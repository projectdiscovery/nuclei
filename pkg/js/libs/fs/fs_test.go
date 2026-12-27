package fs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestReadFileReturnsUint8Array(t *testing.T) {
	executionID := "fs-" + t.Name()
	protocolstate.SetLfaAllowed(&types.Options{ExecutionId: executionID, AllowLocalFileAccess: true})

	path := filepath.Join(t.TempDir(), "data.bin")
	require.NoError(t, os.WriteFile(path, []byte{0xff, 0x00, 0x80, 'A'}, 0o600))

	rt := goja.New()
	rt.SetContextValue("executionId", executionID)
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("fs", map[string]any{"ReadFile": ReadFile, "ReadFileAsString": ReadFileAsString}))
	require.NoError(t, rt.Set("path", path))

	v, err := rt.RunString(`(function(){
		const data = fs.ReadFile(path);
		return [data instanceof Uint8Array, Array.from(data).join(), fs.ReadFileAsString(path).length].join('|');
	})()`)
	require.NoError(t, err)
	require.Equal(t, "true|255,0,128,65|4", v.String())
}
