package hash

import (
	"testing"

	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/goja"
	jsbytes "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/bytes"
	"github.com/stretchr/testify/require"
)

func TestSumMatchesDSLAcrossChunks(t *testing.T) {
	data := make([]byte, 3<<20+7)
	for i := range data {
		data[i] = byte(i * 31)
	}
	for _, algorithm := range []string{"md5", "sha1", "sha256", "sha512", "mmh3"} {
		t.Run(algorithm, func(t *testing.T) {
			h, err := New(algorithm)
			require.NoError(t, err)
			for chunk := data; len(chunk) > 0; {
				n := min(len(chunk), 65521)
				require.NoError(t, h.write(chunk[:n]))
				chunk = chunk[n:]
			}
			want, err := dsl.EvalExpr(algorithm+"(body)", map[string]interface{}{"body": string(data)})
			require.NoError(t, err)
			sum, err := h.Sum()
			require.NoError(t, err)
			require.Equal(t, want, sum)
		})
	}
}

func TestNewRejectsUnknownAlgorithm(t *testing.T) {
	_, err := New("crc32")
	require.Error(t, err)
}

func TestHashNotCreatedByNewErrors(t *testing.T) {
	var h Hash
	require.ErrorIs(t, h.WriteString("x"), errNotCreatedByNew)
	_, err := h.Sum()
	require.ErrorIs(t, err, errNotCreatedByNew)
}

func TestJSWriteAcceptsBytes(t *testing.T) {
	rt := goja.New()
	require.NoError(t, rt.Set("hash", map[string]any{"New": New}))
	require.NoError(t, rt.Set("Buffer", jsbytes.NewBuffer))
	sum := func(code string) string {
		v, err := rt.RunString(`(function(){ const h = hash.New('sha256'); ` + code + `; return h.Sum(); })()`)
		require.NoError(t, err, code)
		return v.String()
	}
	want := sum(`h.WriteString('hi')`)
	for _, code := range []string{
		`h.Write([104, 105])`,
		`h.Write('hi')`,
		`h.Write(new Uint8Array([104, 105]))`,
		`h.Write(new Uint8Array([104, 105]).buffer)`,
		`h.Write(new Buffer([104, 105]))`,
		`h.Write([104]); h.Write([105])`,
	} {
		require.Equal(t, want, sum(code), code)
	}

	// previously 256 was silently hashed as 0x00
	_, err := rt.RunString(`hash.New('sha256').Write([256])`)
	require.ErrorContains(t, err, "value 256 is out of byte range")
}
