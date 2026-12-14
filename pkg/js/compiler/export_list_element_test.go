package compiler

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// A struct element is encoded the way the script sees it, so its fields keep the
// names ExportAs writes instead of the json tags json.Marshal would use.
func TestExportedListElementEncodesAStructLikeTheScript(t *testing.T) {
	t.Parallel()

	runtime := goja.New()
	entry := struct {
		DN string `json:"dn"`
	}{DN: "cn=admin,dc=example,dc=com"}
	require.NoError(t, runtime.Set("entry", entry))

	require.Equal(t, ExportedJSON(`{"DN":"cn=admin,dc=example,dc=com"}`), exportedListElement(runtime.Get("entry"), runtime))
}

// A string stays the string it is, and a null stays distinct from an empty one.
func TestExportedListElementKeepsAStringAndANull(t *testing.T) {
	t.Parallel()

	runtime := goja.New()

	require.Equal(t, "alpha", exportedListElement(runtime.ToValue("alpha"), runtime))
	require.Equal(t, ExportedJSON("null"), exportedListElement(goja.Null(), runtime))
}
