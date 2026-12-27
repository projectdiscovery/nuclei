package compress

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
	"github.com/klauspost/compress/zstd"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

// Encode compresses data in one call and returns the compressed bytes.
// Encodings: gzip, zlib (alias deflate, the HTTP "deflate" format),
// deflate-raw (no zlib header), br and zstd. level is optional: -1 to 9 for
// gzip, zlib and deflate-raw (-1 is the default, 0 stores without
// compression), 0 to 11 for br, and 1 to 22 for zstd.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const body = compress.Encode('gzip', '{"a":1}');
// const stored = compress.Encode('zlib', payload, 0);
// ```
func Encode(ctx context.Context, encoding string, data jsutils.BytesLike, level ...int) (jsutils.Uint8Array, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	out, err := encodeAll(encoding, raw, level)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

func encodeAll(encoding string, data []byte, level []int) ([]byte, error) {
	name := strings.ToLower(strings.TrimSpace(encoding))
	hasLevel := len(level) > 0
	lvl := 0
	if hasLevel {
		lvl = level[0]
	}
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch name {
	case "gzip", "zlib", "deflate", "deflate-raw", "raw-deflate":
		if !hasLevel {
			lvl = flate.DefaultCompression
		}
		if lvl < -1 || lvl > 9 {
			return nil, fmt.Errorf("%s level must be between -1 and 9 (got %d)", name, lvl)
		}
		switch name {
		case "gzip":
			w, err = gzip.NewWriterLevel(&buf, lvl)
		case "zlib", "deflate":
			w, err = zlib.NewWriterLevel(&buf, lvl)
		default:
			w, err = flate.NewWriter(&buf, lvl)
		}
	case "br":
		if !hasLevel {
			lvl = brotli.DefaultCompression
		}
		if lvl < 0 || lvl > 11 {
			return nil, fmt.Errorf("br level must be between 0 and 11 (got %d)", lvl)
		}
		w = brotli.NewWriterLevel(&buf, lvl)
	case "zstd":
		opts := []zstd.EOption{zstd.WithEncoderConcurrency(1)}
		if hasLevel {
			if lvl < 1 || lvl > 22 {
				return nil, fmt.Errorf("zstd level must be between 1 and 22 (got %d)", lvl)
			}
			opts = append(opts, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(lvl)))
		}
		w, err = zstd.NewWriter(&buf, opts...)
	default:
		return nil, fmt.Errorf("unsupported encoding %q (expected gzip, zlib, deflate, deflate-raw, br or zstd)", encoding)
	}
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
