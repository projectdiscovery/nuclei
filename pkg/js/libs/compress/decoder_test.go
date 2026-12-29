package compress

import (
	"bytes"
	stdflate "compress/flate"
	stdgzip "compress/gzip"
	stdzlib "compress/zlib"
	"context"
	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"io"
	"math/rand"
	"net/http/httputil"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

func compressed(t *testing.T, encoding string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "br":
		w = brotli.NewWriter(&buf)
	case "zstd":
		zw, err := zstd.NewWriter(&buf)
		require.NoError(t, err)
		w = zw
	case "identity":
		return data
	}
	_, err := w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func decodeInChunks(t *testing.T, d *Decoder, input []byte) ([]byte, error) {
	t.Helper()
	rng := rand.New(rand.NewSource(1))
	var decoded []byte
	collect := func(out []byte, err error) bool {
		require.LessOrEqual(t, len(out), maxDecodedChunk+64<<10)
		decoded = append(decoded, out...)
		return err == nil && len(out) > 0
	}
	drain := func(out []byte, err error) error {
		for collect(out, err) {
			out, err = d.read()
		}
		return err
	}
	for len(input) > 0 {
		n := min(len(input), 1+rng.Intn(70000))
		out, err := d.write(input[:n])
		if err := drain(out, err); err != nil {
			return decoded, err
		}
		input = input[n:]
	}
	out, err := d.close()
	return decoded, drain(out, err)
}

func TestDecoderMatchesWholeBodyDecode(t *testing.T) {
	data := bytes.Repeat([]byte("nuclei streaming decoder "), 400000)
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd", "identity"} {
		t.Run(encoding, func(t *testing.T) {
			d, err := NewDecoder(t.Context(), encoding)
			require.NoError(t, err)
			decoded, err := decodeInChunks(t, d, compressed(t, encoding, data))
			require.NoError(t, err)
			require.Equal(t, data, decoded)
		})
	}
}

func chunked(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := httputil.NewChunkedWriter(&buf)
	for len(data) > 0 {
		n := min(len(data), 8000)
		_, err := w.Write(data[:n])
		require.NoError(t, err)
		data = data[n:]
	}
	require.NoError(t, w.Close())
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func TestDecoderDecodesChunkedTransfer(t *testing.T) {
	data := bytes.Repeat([]byte("nuclei chunked decoder "), 400000)
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd", "identity"} {
		t.Run(encoding, func(t *testing.T) {
			d, err := NewDecoder(t.Context(), encoding+", chunked")
			require.NoError(t, err)
			decoded, err := decodeInChunks(t, d, chunked(t, compressed(t, encoding, data)))
			require.NoError(t, err)
			require.Equal(t, data, decoded)
		})
	}
}

func TestDecoderFinishesAtLastChunk(t *testing.T) {
	data := bytes.Repeat([]byte("finished "), 1000)
	d, err := NewDecoder(t.Context(), "gzip, chunked")
	require.NoError(t, err)
	input := chunked(t, compressed(t, "gzip", data))

	half := len(input) / 2
	_, err = d.write(input[:half])
	require.NoError(t, err)
	require.False(t, d.Finished())

	out, err := d.write(input[half:])
	require.NoError(t, err)
	var decoded []byte
	for ; len(out) > 0; out, err = d.read() {
		decoded = append(decoded, out...)
	}
	require.NoError(t, err)
	require.Equal(t, data, decoded)
	require.True(t, d.Finished(), "decoder must finish without Close once the last chunk arrives")
}

func TestDecoderAppliesCodingsInReverse(t *testing.T) {
	data := bytes.Repeat([]byte("two codings "), 100000)
	input := compressed(t, "br", compressed(t, "gzip", data))
	d, err := NewDecoder(t.Context(), "gzip, br")
	require.NoError(t, err)
	decoded, err := decodeInChunks(t, d, input)
	require.NoError(t, err)
	require.Equal(t, data, decoded)
}

func TestDecoderReportsTruncatedStream(t *testing.T) {
	data := bytes.Repeat([]byte("truncated "), 200000)
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd", "identity, chunked"} {
		t.Run(encoding, func(t *testing.T) {
			var input []byte
			if encoding == "identity, chunked" {
				input = chunked(t, data)
			} else {
				input = compressed(t, encoding, data)
			}
			d, err := NewDecoder(t.Context(), encoding)
			require.NoError(t, err)
			decoded, err := decodeInChunks(t, d, input[:len(input)/2])
			require.Error(t, err)
			require.True(t, bytes.HasPrefix(data, decoded), "bytes before the cut must still be handed back")
		})
	}
}

func TestDecoderStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	d, err := NewDecoder(ctx, "gzip")
	require.NoError(t, err)
	_, err = d.write(compressed(t, "gzip", []byte("abandoned"))[:5])
	require.NoError(t, err)

	cancel()
	select {
	case <-d.done:
	case <-time.After(time.Second):
		t.Fatal("decode goroutine outlived its context")
	}
}

func TestNewDecoderRejectsUnknownEncoding(t *testing.T) {
	_, err := NewDecoder(t.Context(), "compress")
	require.Error(t, err)
	_, err = NewDecoder(t.Context(), "gzip, compress")
	require.Error(t, err)
}

func TestDecoderNotCreatedByNewDecoderErrors(t *testing.T) {
	var d Decoder
	_, err := d.write([]byte("x"))
	require.ErrorIs(t, err, errNotCreatedByNewDecoder)
	_, err = d.read()
	require.ErrorIs(t, err, errNotCreatedByNewDecoder)
	_, err = d.close()
	require.ErrorIs(t, err, errNotCreatedByNewDecoder)
}

func TestJSDecoderUsesUint8Array(t *testing.T) {
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("compress", map[string]any{"NewDecoder": NewDecoder}))
	require.NoError(t, rt.Set("gz", compressed(t, "gzip", []byte("hello world"))))

	v, err := rt.RunString(`(function(){
		const d = compress.NewDecoder('gzip');
		let text = '';
		const take = (out) => {
			if (!(out instanceof Uint8Array)) throw new Error('not a Uint8Array');
			text += String.fromCharCode(...out);
		};
		// any bytes-like input: here a plain number array
		for (let out = d.Write(Array.from(gz)); out.length > 0; out = d.Read()) take(out);
		for (let out = d.Close(); out.length > 0; out = d.Read()) take(out);
		return text;
	})()`)
	require.NoError(t, err)
	require.Equal(t, "hello world", v.String())

	_, err = rt.RunString(`compress.NewDecoder('gzip').Write([256])`)
	require.ErrorContains(t, err, "value 256 is out of byte range")
}

func TestDecodeOneShot(t *testing.T) {
	data := []byte("one shot decoding of a complete message")
	var raw bytes.Buffer
	fw, err := stdflate.NewWriter(&raw, stdflate.BestCompression)
	require.NoError(t, err)
	_, _ = fw.Write(data)
	require.NoError(t, fw.Close())

	cases := map[string][]byte{
		"gzip":          compressed(t, "gzip", data),
		"deflate":       compressed(t, "deflate", data),
		"zlib":          compressed(t, "deflate", data), // zlib is the explicit name for HTTP deflate
		"deflate-raw":   raw.Bytes(),
		"br":            compressed(t, "br", data),
		"zstd":          compressed(t, "zstd", data),
		"identity":      data,
		"zlib, chunked": chunked(t, compressed(t, "deflate", data)),
	}
	for encoding, input := range cases {
		out, err := decodeAll(encoding, input)
		require.NoError(t, err, encoding)
		require.Equal(t, data, out, encoding)
	}

	_, err = decodeAll("lzma", data)
	require.ErrorContains(t, err, "unsupported encoding")
	_, err = decodeAll("gzip", []byte("not gzip"))
	require.Error(t, err)

	// output is capped like every other script allocation
	var bomb bytes.Buffer
	zw := zlib.NewWriter(&bomb)
	zeros := make([]byte, 1<<20)
	for i := 0; i <= jsutils.MaxAllocation>>20; i++ {
		_, _ = zw.Write(zeros)
	}
	require.NoError(t, zw.Close())
	_, err = decodeAll("zlib", bomb.Bytes())
	require.ErrorContains(t, err, "decoded output exceeds")
}

func TestZstdFrameWindowRespectsAllocationLimit(t *testing.T) {
	// A valid zstd frame of one byte that declares a 512 MiB window.
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x98, 0x09, 0x00, 0x00, 0x41}

	_, err := decodeAll("zstd", frame)
	require.Error(t, err)

	d, err := NewDecoder(t.Context(), "zstd")
	require.NoError(t, err)
	_, err = decodeInChunks(t, d, frame)
	require.Error(t, err)
}

func TestJSDecodeReturnsUint8Array(t *testing.T) {
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("compress", map[string]any{"Decode": Decode}))
	require.NoError(t, rt.Set("z", compressed(t, "deflate", []byte("hi"))))
	v, err := rt.RunString(`(function(){ const out = compress.Decode('zlib', Array.from(z)); return [out instanceof Uint8Array, String.fromCharCode(...out)].join('|'); })()`)
	require.NoError(t, err)
	require.Equal(t, "true|hi", v.String())
}

func TestEncodeRoundTrips(t *testing.T) {
	data := bytes.Repeat([]byte("compress me, then decompress me again. "), 50)
	for _, encoding := range []string{"gzip", "zlib", "deflate", "deflate-raw", "br", "zstd"} {
		for _, level := range [][]int{nil, {1}, {9}} {
			if encoding == "zstd" && level != nil && level[0] == 9 {
				level = []int{19}
			}
			out, err := encodeAll(encoding, data, level)
			require.NoError(t, err, "%s %v", encoding, level)
			require.Less(t, len(out), len(data), "%s %v compresses", encoding, level)
			back, err := decodeAll(encoding, out)
			require.NoError(t, err, "%s %v", encoding, level)
			require.Equal(t, data, back, "%s %v", encoding, level)
		}
	}

	// the output is the standard format other implementations read
	gz, err := encodeAll("gzip", data, nil)
	require.NoError(t, err)
	stdgz, err := stdgzip.NewReader(bytes.NewReader(gz))
	require.NoError(t, err)
	got, err := io.ReadAll(stdgz)
	require.NoError(t, err)
	require.Equal(t, data, got)

	z, err := encodeAll("zlib", data, nil)
	require.NoError(t, err)
	require.Equal(t, byte(0x78), z[0], "zlib header")
	stdz, err := stdzlib.NewReader(bytes.NewReader(z))
	require.NoError(t, err)
	got, err = io.ReadAll(stdz)
	require.NoError(t, err)
	require.Equal(t, data, got)

	raw, err := encodeAll("deflate-raw", data, nil)
	require.NoError(t, err)
	got, err = io.ReadAll(stdflate.NewReader(bytes.NewReader(raw)))
	require.NoError(t, err)
	require.Equal(t, data, got)

	// level 0 stores the data uncompressed
	stored, err := encodeAll("deflate-raw", []byte("abc"), []int{0})
	require.NoError(t, err)
	require.True(t, bytes.Contains(stored, []byte{0x03, 0x00, 0xfc, 0xff, 'a', 'b', 'c'}), "stored block holds the data verbatim: % x", stored)
	got, err = io.ReadAll(stdflate.NewReader(bytes.NewReader(stored)))
	require.NoError(t, err)
	require.Equal(t, "abc", string(got))

	for _, tc := range []struct {
		encoding string
		level    []int
		msg      string
	}{
		{"lzma", nil, "unsupported encoding"},
		{"identity", nil, "unsupported encoding"},
		{"gzip", []int{10}, "gzip level must be between -1 and 9"},
		{"br", []int{12}, "br level must be between 0 and 11"},
		{"zstd", []int{0}, "zstd level must be between 1 and 22"},
	} {
		_, err := encodeAll(tc.encoding, data, tc.level)
		require.ErrorContains(t, err, tc.msg, tc.encoding)
	}
}

func TestJSEncodeReturnsUint8Array(t *testing.T) {
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("compress", map[string]any{"Encode": Encode, "Decode": Decode}))
	v, err := rt.RunString(`(function(){
		const z = compress.Encode('gzip', 'hello');
		const out = compress.Decode('gzip', z);
		return [z instanceof Uint8Array, z[0], z[1], String.fromCharCode(...out)].join('|');
	})()`)
	require.NoError(t, err)
	require.Equal(t, "true|31|139|hello", v.String())
}
