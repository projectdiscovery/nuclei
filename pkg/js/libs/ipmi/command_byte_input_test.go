package ipmi

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion would wrap [0x104] to a 0x04 request byte, which
// asks for a different privilege level than the template wrote; Command reports
// it before anything is sent.
func TestCommandRejectsValueThatIsNotAByte(t *testing.T) {
	vm := goja.New()
	require.NoError(t, vm.Set("client", &Client{session: &established{}}))

	_, err := vm.RunString(`client.Command(0x06, 0x3b, [0x104])`)
	require.ErrorContains(t, err, "index 0: value 260 is out of byte range 0-255")
}
