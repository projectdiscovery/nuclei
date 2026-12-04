package net

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

const (
	// readChunkSize is the size of a single read from the connection.
	readChunkSize = 32 << 10
	// maxReadAll bounds RecvFull(0) and how much data RecvUntil buffers
	// while waiting, unless a larger limit is given.
	maxReadAll = 8 << 20
	// maxExpect bounds the data Expect searches. Every read re-runs the
	// patterns over the data so far, so the budget is kept small.
	maxExpect = 1 << 20
)

type (
	// ExpectResult is the result of NetConn.Expect.
	// Strings hold one character per byte (latin1), so binary data is kept.
	ExpectResult struct {
		// Index of the pattern that matched.
		Index int
		// Match is the text matched by the pattern.
		Match string
		// Groups are the capture groups of the pattern (empty when a group did not match).
		Groups []string
		// Before is the data received before the match.
		Before string
	}
)

// SetTimeoutMs sets the timeout for reads and writes in milliseconds.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.SetTimeoutMs(500);
// ```
func (c *NetConn) SetTimeoutMs(value int) {
	c.timeout = time.Duration(value) * time.Millisecond
}

// Buffered returns the number of received bytes that have not been read yet.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.RecvUntil('\r\n');
// log(conn.Buffered());
// ```
func (c *NetConn) Buffered() int {
	return len(c.pending)
}

// RecvUntil reads until delimiter is received and returns the data before
// it as a Uint8Array; the delimiter is consumed. Data after the delimiter
// is kept for the next read. It fails after the timeout, or when the
// delimiter does not end within the first maxBytes bytes (default 8MB);
// received data is kept in both cases.
// @example
// ```javascript
// const net = require('nuclei/net');
// const bytes = require('nuclei/bytes');
// const conn = net.Open('tcp', 'acme.com:80');
// conn.Send('GET / HTTP/1.0\r\n\r\n');
// const headers = bytes.ToString(conn.RecvUntil('\r\n\r\n'));
// ```
func (c *NetConn) RecvUntil(ctx context.Context, delimiter jsutils.BytesLike, maxBytes ...int) (jsutils.Uint8Array, error) {
	data, delim, err := c.recvUntil(delimiter, maxBytes)
	if err != nil {
		return nil, err
	}
	return c.toValue(ctx, data, delim)
}

// RecvLine reads a line ending in \n and returns it as a UTF-8 string
// without the line ending (\r\n or \n).
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:21');
// const banner = conn.RecvLine(); // '220 FTP server ready'
// ```
func (c *NetConn) RecvLine() (string, error) {
	data, _, err := c.recvUntil(nil, nil)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(data, []byte("\r"))), nil
}

// RecvExactly reads exactly n bytes and returns them as a Uint8Array. Unlike
// RecvFull it fails when fewer bytes arrive before the timeout; the bytes
// that did arrive are kept for the next read.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:445');
// const header = conn.RecvExactly(4);
// ```
func (c *NetConn) RecvExactly(ctx context.Context, n int) (jsutils.Uint8Array, error) {
	if err := c.waitFor(n); err != nil {
		return nil, err
	}
	return c.toValue(ctx, c.take(n))
}

// Peek returns the next n bytes as a Uint8Array without consuming them,
// waiting up to the timeout for them to arrive.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:443');
// const first = conn.Peek(1);
// ```
func (c *NetConn) Peek(ctx context.Context, n int) (jsutils.Uint8Array, error) {
	if err := c.waitFor(n); err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, c.pending[:n])
}

// Expect reads until one of the regular expression patterns matches the
// received data and consumes the data up to the end of the match. Data is
// matched as latin1 (one character per byte) so patterns such as '\xff'
// match single bytes. It fails after the timeout, keeping the data.
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:23');
// const r = conn.Expect('login: ', 'Password: ');
// if (r.Index === 0) conn.Send('admin\r\n');
// ```
// @example
// ```javascript
// const net = require('nuclei/net');
// const conn = net.Open('tcp', 'acme.com:21');
// const r = conn.Expect('^220[ -](.*)\r\n');
// log(r.Groups[0]); // server banner
// ```
func (c *NetConn) Expect(patterns ...string) (*ExpectResult, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("expect needs at least one pattern")
	}
	compiled := make([]*regexp.Regexp, len(patterns))
	for i, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("pattern %d: %w", i, err)
		}
		compiled[i] = re
	}
	if c.conn == nil && len(c.pending) == 0 {
		return nil, errNoConnection
	}
	c.setDeadLineIfOpen()
	defer c.unsetDeadLineIfOpen()
	for {
		text := latin1(c.pending[:min(len(c.pending), maxExpect)])
		best, bestStart, bestEnd := -1, 0, 0
		var bestGroups []int
		for i, re := range compiled {
			loc := re.FindStringSubmatchIndex(text)
			if loc != nil && (best == -1 || loc[0] < bestStart) {
				best, bestStart, bestEnd, bestGroups = i, loc[0], loc[1], loc
			}
		}
		if best >= 0 {
			result := &ExpectResult{
				Index:  best,
				Match:  text[bestStart:bestEnd],
				Before: text[:bestStart],
			}
			for g := 2; g+1 < len(bestGroups); g += 2 {
				if bestGroups[g] < 0 {
					result.Groups = append(result.Groups, "")
					continue
				}
				result.Groups = append(result.Groups, text[bestGroups[g]:bestGroups[g+1]])
			}
			// text offsets are in UTF-8; every character is one received byte
			c.take(utf8.RuneCountInString(text[:bestEnd]))
			return result, nil
		}
		if len(c.pending) >= maxExpect {
			return nil, fmt.Errorf("no pattern matched the first %d bytes", maxExpect)
		}
		if err := c.fill(); err != nil {
			return nil, fmt.Errorf("no pattern matched before %s (%d bytes received are kept): %w", describeReadError(err), len(c.pending), err)
		}
	}
}

// recvUntil consumes the data up to delimiter and the delimiter itself, and
// returns both.
func (c *NetConn) recvUntil(delimiter jsutils.BytesLike, maxBytes []int) ([]byte, []byte, error) {
	delim := []byte("\n")
	if delimiter != nil {
		d, err := jsutils.ToBytes(delimiter)
		if err != nil {
			return nil, nil, err
		}
		delim = d
	}
	if len(delim) == 0 {
		return nil, nil, fmt.Errorf("delimiter cannot be empty")
	}
	limit := maxReadAll
	if len(maxBytes) > 0 && maxBytes[0] > 0 {
		if err := jsutils.CheckAllocation(int64(maxBytes[0]), "maximum size"); err != nil {
			return nil, nil, err
		}
		limit = maxBytes[0]
	}
	if c.conn == nil && len(c.pending) == 0 {
		return nil, nil, errNoConnection
	}
	c.setDeadLineIfOpen()
	defer c.unsetDeadLineIfOpen()
	searchFrom := 0
	for {
		// only a delimiter that ends within the limit counts, so the result
		// does not depend on how the data was split across reads
		window := c.pending[:min(len(c.pending), limit)]
		if idx := bytes.Index(window[searchFrom:], delim); idx >= 0 {
			idx += searchFrom
			data := c.take(idx)
			c.take(len(delim))
			return data, delim, nil
		}
		if len(c.pending) >= limit {
			return nil, nil, fmt.Errorf("delimiter %q not found in the first %d bytes", delim, limit)
		}
		// the delimiter may span the end of the data received so far
		searchFrom = max(0, len(c.pending)-len(delim)+1)
		if err := c.fill(); err != nil {
			return nil, nil, fmt.Errorf("delimiter %q not found before %s (%d bytes received are kept): %w", delim, describeReadError(err), len(c.pending), err)
		}
	}
}

// toValue returns data, which the connection has already consumed, as a
// Uint8Array. When that fails the data (and anything consumed with it, such as
// a delimiter) is put back in front of the unread bytes, so a failed call does
// not lose what the server sent.
func (c *NetConn) toValue(ctx context.Context, data []byte, consumedAfter ...[]byte) (jsutils.Uint8Array, error) {
	value, err := jsutils.BytesToValue(ctx, data)
	if err != nil {
		restored := append([]byte(nil), data...)
		for _, extra := range consumedAfter {
			restored = append(restored, extra...)
		}
		c.pending = append(restored, c.pending...)
		return nil, err
	}
	return value, nil
}

// waitFor reads until at least n bytes are pending.
func (c *NetConn) waitFor(n int) error {
	if n < 0 {
		return fmt.Errorf("read length cannot be negative (got %d)", n)
	}
	if err := jsutils.CheckAllocation(int64(n), "read length"); err != nil {
		return err
	}
	if len(c.pending) >= n {
		return nil
	}
	if c.conn == nil {
		return errNoConnection
	}
	c.setDeadLine()
	defer c.unsetDeadLine()
	for len(c.pending) < n {
		if err := c.fill(); err != nil {
			return fmt.Errorf("received %d of %d bytes before %s (they are kept): %w", len(c.pending), n, describeReadError(err), err)
		}
	}
	return nil
}

// fill reads once from the connection into the pending buffer.
func (c *NetConn) fill() error {
	if c.conn == nil {
		return errNoConnection
	}
	if err := c.takePendingErr(); err != nil {
		return err
	}
	buf := make([]byte, readChunkSize)
	n, err := c.conn.Read(buf)
	c.pending = append(c.pending, buf[:n]...)
	if n > 0 {
		c.keepPendingErr(err)
		return nil
	}
	if err == nil {
		return io.ErrNoProgress
	}
	return err
}

// keepPendingErr saves an error that arrived together with data, so the
// next read reports it without reading again. Timeouts are not kept: the
// next read sets a new deadline.
func (c *NetConn) keepPendingErr(err error) {
	if err != nil && !isTimeout(err) {
		c.pendingErr = err
	}
}

// takePendingErr returns and clears a saved read error.
func (c *NetConn) takePendingErr() error {
	err := c.pendingErr
	c.pendingErr = nil
	return err
}

// take removes and returns the first n pending bytes.
func (c *NetConn) take(n int) []byte {
	data := append([]byte(nil), c.pending[:n]...)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	return data
}

func (c *NetConn) setDeadLineIfOpen() {
	if c.conn != nil {
		c.setDeadLine()
	}
}

func (c *NetConn) unsetDeadLineIfOpen() {
	if c.conn != nil {
		c.unsetDeadLine()
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

// isEOF reports a clean end of the stream (not a reset).
func isEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// isClosed reports errors that mean the peer ended the stream.
func isClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

func describeReadError(err error) string {
	switch {
	case isTimeout(err):
		return "the timeout"
	case isClosed(err):
		return "the connection was closed"
	default:
		return "a read error"
	}
}

// latin1 maps every byte to the character with the same code point.
func latin1(data []byte) string {
	var sb strings.Builder
	sb.Grow(len(data))
	for _, b := range data {
		if b < utf8.RuneSelf {
			sb.WriteByte(b)
		} else {
			sb.WriteRune(rune(b))
		}
	}
	return sb.String()
}
