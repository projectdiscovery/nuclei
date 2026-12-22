package kerberos

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion wrapped [0x17e] to 0x7e, the KRB-ERROR tag, and
// returned bytes the template never wrote; the element is reported instead.
func TestCheckKrbErrorTakesBytesAsWritten(t *testing.T) {
	vm := goja.New()
	require.NoError(t, vm.Set("CheckKrbError", CheckKrbError))

	_, err := vm.RunString(`CheckKrbError([0x17e])`)
	require.ErrorContains(t, err, "byte 0 is 382, outside 0-255")

	value, err := vm.RunString(`CheckKrbError([1, 2])`)
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2}, value.Export())
}
