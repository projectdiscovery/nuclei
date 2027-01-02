package kerberos

import (
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion would wrap [0x17e] to 0x7e, the KRB-ERROR tag, and
// return bytes the template never wrote; the element is reported instead.
func TestCheckKrbErrorTakesBytesAsWritten(t *testing.T) {
	vm := goja.New()
	vm.SetContextValue(jsutils.RuntimeContextKey, vm)
	require.NoError(t, vm.Set("CheckKrbError", CheckKrbError))

	_, err := vm.RunString(`CheckKrbError([0x17e])`)
	require.ErrorContains(t, err, "index 0: value 382 is out of byte range 0-255")

	value, err := vm.RunString(`CheckKrbError([1, 2])`)
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2}, value.Export())
}
