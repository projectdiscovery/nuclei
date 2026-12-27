package hash

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/goja"
	jsbytes "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/bytes"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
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

func TestJSDigestReturnsRawBytes(t *testing.T) {
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("hash", map[string]any{"New": New, "Digest": Digest}))
	for _, algorithm := range []string{"md5", "sha1", "sha256", "sha512", "mmh3"} {
		v, err := rt.RunString(`(function(){
			const h = hash.New('` + algorithm + `');
			h.WriteString('nuclei');
			const raw = h.Digest();
			const hex = Array.from(raw).map(b => b.toString(16).padStart(2, '0')).join('');
			const once = Array.from(hash.Digest('` + algorithm + `', 'nuclei')).map(b => b.toString(16).padStart(2, '0')).join('');
			return [raw instanceof Uint8Array, hex, once].join('|');
		})()`)
		require.NoError(t, err, algorithm)
		parts := strings.Split(v.String(), "|")
		require.Equal(t, "true", parts[0], algorithm)
		require.Equal(t, parts[1], parts[2], "one-shot and streaming digests match for %s", algorithm)

		h, err := New(algorithm)
		require.NoError(t, err)
		require.NoError(t, h.WriteString("nuclei"))
		if algorithm != "mmh3" {
			// Sum is the hex of the same bytes (mmh3 Sum is the signed decimal DSL value)
			sum, err := h.Sum()
			require.NoError(t, err)
			require.Equal(t, sum, parts[1], algorithm)
		}
	}
	_, err := rt.RunString(`hash.Digest('crc32', 'x')`)
	require.ErrorContains(t, err, "unsupported hash algorithm")
}
