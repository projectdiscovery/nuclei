package ipmi

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion wrapped [0x104] to a 0x04 request byte, which
// asks for a different privilege level than the template wrote; it is reported
// before anything is sent.
func TestCommandRejectsValueThatIsNotAByte(t *testing.T) {
	vm := goja.New()
	require.NoError(t, vm.Set("client", &Client{session: &established{}}))

	_, err := vm.RunString(`client.Command(0x06, 0x3b, [0x104])`)
	require.ErrorContains(t, err, "byte 0 is 260, outside 0-255")
}
