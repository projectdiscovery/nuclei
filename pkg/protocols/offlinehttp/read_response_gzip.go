package offlinehttp

import (
	"bytes"
	"compress/gzip"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	unitutils "github.com/projectdiscovery/utils/unit"
)

// defaultDecodedBodyLimit bounds the body this package decodes from a saved
// response when the scan sets no limit of its own. A saved body is compressed
// on disk, so a small file can decode into a much larger buffer, and the size
// check on the file itself bounds only the compressed bytes.
const defaultDecodedBodyLimit = 10 * unitutils.Mega

// decodeSavedBody decodes a saved response body that is still gzip-compressed,
// the way the http transport decodes one for a live request. A dump written by
// a browser or by an intercepting proxy keeps the bytes the server sent, so the
// body on disk is compressed while the same response read live arrives decoded:
// without this a template that matches a body word or extracts from the body
// silently finds nothing on the saved copy of a response it matches live.
//
// Only gzip is decoded, because that is the one encoding the transport decodes
// on its own; any other encoding stays as it is, as it does live. A body that
// does not decode - a truncated dump, or a header a proxy rewrote - is left
// exactly as it was read, so a damaged dump still scans against the bytes it
// has instead of failing.
func decodeSavedBody(resp *http.Response, limit int64) {
	if resp == nil || resp.Body == nil {
		return
	}
	// A comma-separated list of encodings is applied in order and the transport
	// leaves all of them alone, so only a single gzip encoding is decoded here.
	// Two Content-Encoding lines are two layers by the same rule.
	if len(resp.Header.Values("Content-Encoding")) != 1 ||
		!strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		return
	}

	compressed, readErr := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		_ = closeErr
	}
	// A dump cut short of the Content-Length it declares is the usual damaged
	// dump. The bytes that are there are kept, and the response is told its real
	// length, or the dump of it fails and nothing is scanned at all.
	restore := func() {
		resp.Body = io.NopCloser(bytes.NewReader(compressed))
		if len(compressed) == 0 {
			// No body byte was read: a HEAD response declares the length of the
			// body it never carries, and a 304 or header-only dump such as the
			// output of `curl -I` carries none at all. Their headers are what the
			// server sent, so they are left alone - except for a declared length
			// the dump cannot write. An empty body under a nonzero length fails to
			// dump, so the length is unknown to the writer while the header keeps
			// what the server said.
			if resp.Request == nil || resp.Request.Method != http.MethodHead {
				if resp.ContentLength > 0 {
					resp.ContentLength = -1
				}
			}
			return
		}
		// A declared length follows the bytes that are there, or the dump of a
		// cut body fails and nothing is scanned at all. A close-delimited body
		// declares no length, so it stays unknown and gains none in the dump.
		if resp.ContentLength >= 0 {
			resp.ContentLength = int64(len(compressed))
		}
		// The dump's Content-Length header is the length the server declared and
		// the bytes here are fewer. Left at the declared length, the header
		// matcher would report a length the response no longer has, so the header
		// follows the body the scan reads.
		if resp.Header.Get("Content-Length") != "" {
			resp.Header.Set("Content-Length", strconv.FormatInt(int64(len(compressed)), 10))
		}
	}
	if readErr != nil && len(compressed) == 0 {
		restore()
		return
	}

	if limit <= 0 {
		limit = defaultDecodedBodyLimit
	}
	// The read asks for one byte past the limit to tell a body that fits from one
	// that does not, so saturate: at MaxInt64 that addition wraps, and a wrapped
	// reader returns no bytes at all and loses a body that was there.
	if limit >= math.MaxInt64-1 {
		limit = math.MaxInt64 - 1
	}
	// A body may be several gzip members, and a live scan decodes all of them. A
	// dump whose stream is followed by stray bytes - a trailing CRLF a tool
	// appended - still holds every member before those bytes, so they are read
	// one at a time and the ones that completed are kept.
	decoded, ok := readGzipMembers(compressed, limit)
	if !ok {
		restore()
		return
	}
	if int64(len(decoded)) > limit {
		// A body that decodes past the limit is kept up to it: a scan reads a
		// body up to its own limit live too, and the rest would not be read.
		decoded = decoded[:limit]
	}

	resp.Body = io.NopCloser(bytes.NewReader(decoded))
	// The transport reports a decompressed response with an unknown length, and
	// the dump of it therefore carries no Content-Length, as a live one does not.
	resp.ContentLength = -1
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Uncompressed = true
}

// readGzipMembers decodes every gzip member in a saved body up to limit bytes.
// The members are read one at a time rather than as a single multistream read so
// that a stream followed by stray bytes, or one whose last member is cut short,
// keeps the members that completed: a multistream read fails on those bytes and
// leaves only the first member to scan.
func readGzipMembers(compressed []byte, limit int64) ([]byte, bool) {
	var decoded bytes.Buffer
	completed := false
	rest := compressed
	for len(rest) > 0 && int64(decoded.Len()) <= limit {
		source := bytes.NewReader(rest)
		reader, err := gzip.NewReader(source)
		if err != nil {
			// These bytes are not a member: a tool's trailing bytes after the last
			// one, or a header a proxy rewrote.
			break
		}
		reader.Multistream(false)

		before := decoded.Len()
		_, copyErr := io.Copy(&decoded, io.LimitReader(reader, limit+1-int64(before)))
		_ = reader.Close()
		if copyErr != nil {
			// A member cut short is not a body, so what it decoded is dropped and
			// the members that completed before it are kept. A read that stopped at
			// the limit never reaches the error, so a body past the limit is kept.
			decoded.Truncate(before)
			break
		}
		completed = true
		consumed := len(rest) - source.Len()
		if consumed <= 0 {
			break
		}
		rest = rest[consumed:]
	}
	// A member that completed is a decoded body even when it decodes to nothing:
	// a gzip stream of an empty body is what a server sends for one, and a scan
	// reads it as an empty body with no encoding left, as it does live.
	return decoded.Bytes(), completed
}
