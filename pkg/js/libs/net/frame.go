package net

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"time"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

// defaultMaxFrame bounds RecvFrame unless MaxSize is given.
const defaultMaxFrame = 16 << 20

type (
	// FrameOptions describes where the length of a message is found and what
	// it counts, for NetConn.RecvFrame.
	FrameOptions struct {
		// Offset is the position of the length field in the header (0).
		Offset int
		// HeaderSize is the number of header bytes, including the length
		// field (default Offset + the field size).
		HeaderSize int
		// IncludesHeader is true when the length counts the header bytes too.
		IncludesHeader bool
		// Adjust is added to the length value, for lengths that count from a
		// different point than the end of the header.
		Adjust int
		// MaxSize is the largest accepted frame, header included (16 MiB).
		MaxSize int
		// Magic, when set, are the bytes every frame must start with (e.g.
		// [3, 0] for TPKT, [5] for DCE/RPC). Other data fails fast instead
		// of being read as a length.
		Magic jsutils.BytesLike
	}
)

// RecvFrame receives one complete length-prefixed message and returns it,
// header included. lengthFormat is a single integer field: a struct format
// such as 'B', '>H', '<I' or a wide integer such as 'u24be'.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:3389');
// // TPKT: version, reserved, 16-bit length of the whole packet
// const pdu = conn.RecvFrame('>H', { Offset: 2, HeaderSize: 4, IncludesHeader: true, Magic: [3, 0] });
// // DCE/RPC: fragment length at offset 8 of a 16 byte header
// const frag = conn.RecvFrame('<H', { Offset: 8, HeaderSize: 16, IncludesHeader: true });
// // NetBIOS session: 24-bit length after the type byte
// const smb = conn.RecvFrame('u24be', { Offset: 1 });
// ```
func (c *NetConn) RecvFrame(ctx context.Context, lengthFormat string, options ...FrameOptions) (jsutils.Uint8Array, error) {
	var opts FrameOptions
	if len(options) > 0 {
		opts = options[0]
	}
	field, err := structfmt.ParseIntField(lengthFormat)
	if err != nil {
		return nil, fmt.Errorf("length %w", err)
	}
	if opts.Offset < 0 {
		return nil, fmt.Errorf("frame Offset cannot be negative (got %d)", opts.Offset)
	}
	// the sums below must not wrap: an Offset near the largest int would
	// pass the header checks and then slice outside the received data
	if opts.Offset > math.MaxInt-field.Size {
		return nil, fmt.Errorf("frame Offset %d is too large", opts.Offset)
	}
	header := opts.HeaderSize
	if header == 0 {
		header = opts.Offset + field.Size
	}
	if header < opts.Offset+field.Size {
		return nil, fmt.Errorf("frame HeaderSize %d is smaller than the length field end (%d)", header, opts.Offset+field.Size)
	}
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = defaultMaxFrame
	}
	if maxSize < header {
		return nil, fmt.Errorf("frame MaxSize %d is smaller than the %d byte header", maxSize, header)
	}
	var magic []byte
	if opts.Magic != nil && !goja.IsUndefined(opts.Magic) && !goja.IsNull(opts.Magic) {
		if magic, err = jsutils.ToBytes(opts.Magic); err != nil {
			return nil, fmt.Errorf("frame Magic: %w", err)
		}
		if len(magic) > header {
			return nil, fmt.Errorf("frame Magic is longer than the %d byte header", header)
		}
	}
	if len(magic) > 0 {
		if err := c.waitFor(len(magic)); err != nil {
			return nil, fmt.Errorf("frame header: %w", err)
		}
		if !bytes.Equal(c.pending[:len(magic)], magic) {
			return nil, fmt.Errorf("data does not start with the frame magic % x (got % x)", magic, c.pending[:len(magic)])
		}
	}
	if err := c.waitFor(header); err != nil {
		return nil, fmt.Errorf("frame header: %w", err)
	}
	value, err := field.Unpack(c.pending[opts.Offset : opts.Offset+field.Size])
	if err != nil {
		return nil, err
	}
	length, err := structfmt.Length(value)
	if err != nil {
		return nil, err
	}
	total := length + opts.Adjust
	if !opts.IncludesHeader {
		total += header
	}
	if total < header {
		return nil, fmt.Errorf("frame length %d is smaller than its %d byte header", total, header)
	}
	if total > maxSize {
		return nil, fmt.Errorf("frame length %d exceeds the maximum of %d bytes", total, maxSize)
	}
	if err := c.waitFor(total); err != nil {
		return nil, fmt.Errorf("frame of %d bytes: %w", total, err)
	}
	return jsutils.BytesToValue(ctx, c.take(total))
}

// Poll waits up to timeoutMs for data and reports whether a read would not
// block: true when data is buffered or arrives, or the peer closed the
// connection (the following read then reports it). Nothing is consumed.
// Poll(0) checks without waiting, apart from a millisecond to look at the socket.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:5672');
// const frame = conn.Poll(1500) ? conn.RecvFrame('>I', { Offset: 3, HeaderSize: 7, Adjust: 1 }) : null;
// ```
func (c *NetConn) Poll(timeoutMs int) (bool, error) {
	if len(c.pending) > 0 {
		return true, nil
	}
	if c.conn == nil {
		return false, errNoConnection
	}
	if timeoutMs < 0 {
		return false, fmt.Errorf("timeout cannot be negative (got %d)", timeoutMs)
	}
	// a deadline that has already passed can fail the read before it looks at
	// the socket, so even Poll(0) gets a moment to see data that is waiting
	wait := max(time.Duration(timeoutMs)*time.Millisecond, time.Millisecond)
	_ = c.conn.SetReadDeadline(time.Now().Add(wait))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	err := c.fill()
	switch {
	case len(c.pending) > 0:
		return true, nil
	case err == nil:
		return false, nil
	case isTimeout(err):
		return false, nil
	case isClosed(err):
		// keep the error, so the following read reports it (a reset is not
		// the same as the end of the stream) without reading again
		c.pendingErr = err
		return true, nil
	}
	return false, err
}
