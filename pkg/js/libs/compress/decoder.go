// Package compress exposes streaming decompression to nuclei JavaScript templates.
package compress

import (
	"bytes"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httputil"
	"slices"
	"strings"

	"github.com/dsnet/compress/brotli"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
	"github.com/klauspost/compress/zstd"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

// maxDecodedChunk caps the decoded bytes one call hands back.
const maxDecodedChunk = 1 << 20

type pauseReason int

const (
	needInput pauseReason = iota
	outputFull
	finished
)

type (
	// Decoder decodes a compressed stream written to it in chunks. Each call
	// returns up to about 1 MB; call Read until it returns nothing before the
	// next Write.
	// @example
	// ```javascript
	// const compress = require('nuclei/compress');
	// const hash = require('nuclei/hash');
	// const d = compress.NewDecoder('gzip');
	// const h = hash.New('sha256');
	// for (const chunk of chunks) {
	//   for (let out = d.Write(chunk); out.length > 0; out = d.Read()) h.Write(out);
	// }
	// for (let out = d.Close(); out.length > 0; out = d.Read()) h.Write(out);
	// log(h.Sum());
	// ```
	Decoder struct {
		ctx context.Context
		// The decode goroutine and the template's calls take turns over these
		// channels, so no field is accessed by both at once.
		resume chan []byte
		paused chan pauseReason
		done   chan struct{}
		out    []byte

		state      pauseReason
		inputEnded bool

		pending []byte
		eof     bool
		err     error
	}
)

// openers returns the readers that undo encoding (comma-separated, in the
// order the encodings were applied).
func openers(encoding string) (func(io.Reader) (io.Reader, func(), error), error) {
	var opens []func(io.Reader) (io.Reader, func(), error)
	for name := range strings.SplitSeq(encoding, ",") {
		switch name = strings.ToLower(strings.TrimSpace(name)); name {
		case "gzip":
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				zr, err := gzip.NewReader(r)
				return zr, func() {}, err
			})
		case "deflate", "zlib":
			// HTTP "deflate" is the zlib format (RFC 1950)
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				zr, err := zlib.NewReader(r)
				return zr, func() {}, err
			})
		case "deflate-raw", "raw-deflate":
			// raw deflate stream without the zlib header (RFC 1951)
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				fr := flate.NewReader(r)
				return fr, func() { _ = fr.Close() }, nil
			})
		case "br":
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				br, err := brotli.NewReader(r, nil)
				return br, func() {}, err
			})
		case "zstd":
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				// One goroutine so no background workers outlive the stream.
				// A frame header can declare a window as large as 512 MiB;
				// clamp it to the script allocation limit.
				zr, err := zstd.NewReader(r,
					zstd.WithDecoderConcurrency(1),
					zstd.WithDecoderMaxMemory(jsutils.MaxAllocation),
				)
				if err != nil {
					return nil, nil, err
				}
				return zr, zr.Close, nil
			})
		case "chunked":
			opens = append(opens, func(r io.Reader) (io.Reader, func(), error) {
				return httputil.NewChunkedReader(r), func() {}, nil
			})
		case "", "identity":
		default:
			return nil, fmt.Errorf("unsupported encoding %q, expected gzip, deflate (zlib), deflate-raw, br, zstd, chunked or identity", name)
		}
	}
	slices.Reverse(opens)
	return func(r io.Reader) (io.Reader, func(), error) {
		var closers []func()
		closeAll := func() {
			for _, c := range slices.Backward(closers) {
				c()
			}
		}
		for _, o := range opens {
			next, c, err := o(r)
			if err != nil {
				closeAll()
				return nil, nil, err
			}
			r = next
			closers = append(closers, c)
		}
		return r, closeAll, nil
	}, nil
}

// Decode decodes a complete message in one call and returns the output as a
// Uint8Array. Use it for small, fully received payloads; use NewDecoder for
// streams. Encodings are those of NewDecoder.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const body = compress.Decode('zlib', reply.subarray(16));
// ```
func Decode(ctx context.Context, encoding string, data jsutils.BytesLike) (jsutils.Uint8Array, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	out, err := decodeAll(encoding, raw)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

func decodeAll(encoding string, data []byte) ([]byte, error) {
	open, err := openers(encoding)
	if err != nil {
		return nil, err
	}
	r, closeAll, err := open(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer closeAll()
	out, err := io.ReadAll(io.LimitReader(r, jsutils.MaxAllocation+1))
	if err != nil {
		return nil, err
	}
	if len(out) > jsutils.MaxAllocation {
		return nil, fmt.Errorf("decoded output exceeds %d bytes", jsutils.MaxAllocation)
	}
	return out, nil
}

// NewDecoder returns a decoder for gzip, deflate (zlib), deflate-raw, br,
// zstd, chunked or identity. List several comma-separated, in the order
// they were applied.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const d = compress.NewDecoder('br');
// // Content-Encoding: gzip sent with Transfer-Encoding: chunked
// const c = compress.NewDecoder('gzip, chunked');
// ```
func NewDecoder(ctx context.Context, encoding string) (*Decoder, error) {
	open, err := openers(encoding)
	if err != nil {
		return nil, err
	}
	d := &Decoder{
		ctx:    ctx,
		resume: make(chan []byte),
		paused: make(chan pauseReason),
		done:   make(chan struct{}),
	}
	go d.run(open)
	d.wait()
	return d, nil
}

// Write decodes the next chunk (Uint8Array, number[], ArrayBuffer or
// Buffer) and returns up to about 1 MB of output as a Uint8Array.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const d = compress.NewDecoder('gzip');
// const out = d.Write(chunk);
// ```
func (d *Decoder) Write(ctx context.Context, chunk jsutils.BytesLike) (jsutils.Uint8Array, error) {
	if d.done == nil {
		return nil, errNotCreatedByNewDecoder
	}
	raw, err := jsutils.ToBytes(chunk)
	if err != nil {
		return nil, err
	}
	return toValue(ctx)(d.write(raw))
}

func (d *Decoder) write(chunk []byte) ([]byte, error) {
	if d.done == nil {
		return nil, errNotCreatedByNewDecoder
	}
	if d.inputEnded {
		return nil, errors.New("decoder is closed")
	}
	if d.state == outputFull {
		return nil, errors.New("decoded bytes are waiting: call Read until it returns no bytes before writing more")
	}
	if d.state == needInput && len(chunk) > 0 {
		// The decode goroutine may still hold the chunk after Write returns.
		d.resumeWith(bytes.Clone(chunk))
	}
	return d.result()
}

// Read returns more decoded bytes as a Uint8Array, or none once the
// decoder needs input.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const d = compress.NewDecoder('gzip');
// for (let out = d.Write(chunk); out.length > 0; out = d.Read()) log(out.length);
// ```
func (d *Decoder) Read(ctx context.Context) (jsutils.Uint8Array, error) {
	return toValue(ctx)(d.read())
}

func (d *Decoder) read() ([]byte, error) {
	if d.done == nil {
		return nil, errNotCreatedByNewDecoder
	}
	d.advance()
	return d.result()
}

// Close ends the input and returns the last decoded bytes as a Uint8Array. A truncated
// stream errors once the bytes before the cut have been returned.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const d = compress.NewDecoder('gzip');
// d.Write(chunk);
// for (let out = d.Close(); out.length > 0; out = d.Read()) log(out.length);
// ```
func (d *Decoder) Close(ctx context.Context) (jsutils.Uint8Array, error) {
	return toValue(ctx)(d.close())
}

func (d *Decoder) close() ([]byte, error) {
	if d.done == nil {
		return nil, errNotCreatedByNewDecoder
	}
	d.inputEnded = true
	d.advance()
	return d.result()
}

// Finished reports whether a stream that marks its own end, such as a
// chunked body, has ended and all its output was read.
// @example
// ```javascript
// const compress = require('nuclei/compress');
// const d = compress.NewDecoder('gzip, chunked');
// while (!d.Finished()) for (let out = d.Write(conn.Recv(65536)); out.length > 0; out = d.Read()) log(out.length);
// ```
func (d *Decoder) Finished() bool {
	return d.state == finished && len(d.out) == 0
}

var errNotCreatedByNewDecoder = errors.New("decoder was not created with compress.NewDecoder")

func (d *Decoder) advance() {
	for len(d.out) == 0 && (d.state == outputFull || d.state == needInput && d.inputEnded) {
		d.resumeWith(nil)
	}
}

func (d *Decoder) result() ([]byte, error) {
	out := d.out
	d.out = nil
	if len(out) == 0 && d.state == finished {
		return nil, d.err
	}
	return out, nil
}

func (d *Decoder) resumeWith(chunk []byte) {
	select {
	case d.resume <- chunk:
		d.wait()
	case <-d.done:
		d.state = finished
	}
}

func (d *Decoder) wait() {
	select {
	case d.state = <-d.paused:
	case <-d.done:
		d.state = finished
	}
}

func (d *Decoder) run(open func(io.Reader) (io.Reader, func(), error)) {
	defer close(d.done)
	r, closeReader, err := open(decoderInput{d})
	if err != nil {
		d.err = err
		return
	}
	defer closeReader()
	_, err = io.Copy(decoderOutput{d}, r)
	d.err = err
}

func (d *Decoder) pause(reason pauseReason) ([]byte, error) {
	select {
	case d.paused <- reason:
	case <-d.ctx.Done():
		return nil, context.Cause(d.ctx)
	}
	select {
	case chunk := <-d.resume:
		return chunk, nil
	case <-d.ctx.Done():
		return nil, context.Cause(d.ctx)
	}
}

type decoderInput struct{ d *Decoder }

func (in decoderInput) Read(p []byte) (int, error) {
	d := in.d
	for len(d.pending) == 0 {
		if d.eof {
			return 0, io.EOF
		}
		chunk, err := d.pause(needInput)
		if err != nil {
			return 0, err
		}
		if chunk == nil {
			d.eof = true
		}
		d.pending = chunk
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}

type decoderOutput struct{ d *Decoder }

func (out decoderOutput) Write(p []byte) (int, error) {
	d := out.d
	d.out = append(d.out, p...)
	if len(d.out) >= maxDecodedChunk {
		if _, err := d.pause(outputFull); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// toValue returns a function converting a decode result into a Uint8Array.
func toValue(ctx context.Context) func([]byte, error) (jsutils.Uint8Array, error) {
	return func(data []byte, err error) (jsutils.Uint8Array, error) {
		if err != nil {
			return nil, err
		}
		return jsutils.BytesToValue(ctx, data)
	}
}
