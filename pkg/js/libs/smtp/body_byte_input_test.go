package smtp

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion would wrap [104, 256] to "h\x00"; the element is
// reported instead, and a string or a byte array still sets the body.
func TestBodyTakesBytesAsWritten(t *testing.T) {
	vm := goja.New()
	msg := &SMTPMessage{}
	require.NoError(t, vm.Set("m", msg))

	_, err := vm.RunString(`m.Body([104, 256])`)
	require.ErrorContains(t, err, "index 1: value 256 is out of byte range 0-255")

	for _, script := range []string{`m.Body("hi")`, `m.Body([104, 105])`, `m.Body([104]).Body("hi")`} {
		_, err := vm.RunString(script)
		require.NoError(t, err, script)
		require.Equal(t, []byte("hi"), msg.msg, script)
	}
}
