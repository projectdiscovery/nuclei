package ikev2

import (
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

func TestEncodeReturnsUint8Array(t *testing.T) {
	msg := &IKEMessage{InitiatorSPI: 0x0102030405060708, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_SA_INIT}
	want, err := msg.encode()
	require.NoError(t, err)
	require.NotEmpty(t, want)

	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("msg", msg))
	v, err := rt.RunString(`(function(){
		const encoded = msg.Encode();
		if (!(encoded instanceof Uint8Array)) throw new Error('not a Uint8Array');
		return Array.from(encoded);
	})()`)
	require.NoError(t, err)

	var got []byte
	require.NoError(t, rt.ExportTo(v, &got))
	require.Equal(t, want, got)
}
