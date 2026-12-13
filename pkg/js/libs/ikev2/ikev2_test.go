package ikev2

import (
	"encoding/hex"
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

// Golden vectors were produced by the n3iwf message encoder that this package
// used before the inline encoder replaced it. The wire format must not change.
func TestEncodeGoldenVectors(t *testing.T) {
	tests := []struct {
		name  string
		build func() *IKEMessage
		want  string
	}{
		{
			name: "header only",
			build: func() *IKEMessage {
				return &IKEMessage{InitiatorSPI: 0x0102030405060708, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_SA_INIT, Flags: IKE_FLAGS_InitiatorBitCheck}
			},
			want: "0102030405060708000000000000000000202208000000000000001c",
		},
		{
			name: "single nonce",
			build: func() *IKEMessage {
				m := &IKEMessage{InitiatorSPI: 0x1122334455667788, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_SA_INIT, Flags: IKE_FLAGS_InitiatorBitCheck}
				require.NoError(t, m.AppendPayload(&IKENonce{NonceData: []byte{1, 2, 3}}))
				return m
			},
			want: "1122334455667788000000000000000028202208000000000000002300000007010203",
		},
		{
			name: "single notify",
			build: func() *IKEMessage {
				m := &IKEMessage{InitiatorSPI: 0xdeadbeefcafebabe, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_AUTH}
				require.NoError(t, m.AppendPayload(&IKENotification{NotifyMessageType: IKE_NOTIFY_NO_PROPOSAL_CHOSEN, NotificationData: []byte{9, 8, 7, 6}}))
				return m
			},
			want: "deadbeefcafebabe00000000000000002920230000000000000000280000000c0000000e09080706",
		},
		{
			name: "mixed chain with large notify data",
			build: func() *IKEMessage {
				m := &IKEMessage{InitiatorSPI: 1, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_CREATE_CHILD_SA, Flags: 0x20}
				require.NoError(t, m.AppendPayload(&IKENonce{NonceData: make([]byte, 32)}))
				require.NoError(t, m.AppendPayload(&IKENotification{NotifyMessageType: IKE_NOTIFY_USE_TRANSPORT_MODE}))
				require.NoError(t, m.AppendPayload(&IKENonce{NonceData: []byte{0xff}}))
				require.NoError(t, m.AppendPayload(&IKENotification{NotifyMessageType: 1, NotificationData: make([]byte, 300)}))
				return m
			},
			want: "00000000000000010000000000000000282024200000000000000181290000240000000000000000000000000000000000000000000000000000000000000000280000080000400729000005ff0000013400000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name: "empty nonce",
			build: func() *IKEMessage {
				m := &IKEMessage{InitiatorSPI: 2, Version: IKE_VERSION_2, ExchangeType: IKE_EXCHANGE_INFORMATIONAL}
				require.NoError(t, m.AppendPayload(&IKENonce{}))
				return m
			},
			want: "0000000000000002000000000000000028202500000000000000002000000004",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.build().encode()
			require.NoError(t, err)
			require.Equal(t, tt.want, hex.EncodeToString(got))
		})
	}
}

func TestAppendPayloadRejectsForeignType(t *testing.T) {
	m := &IKEMessage{}
	require.Error(t, m.AppendPayload("not a payload"))
	require.Error(t, m.AppendPayload(struct{}{}))
	require.NoError(t, m.AppendPayload(&IKENonce{}))
}
