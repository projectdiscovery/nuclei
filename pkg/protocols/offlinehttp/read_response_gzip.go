package offlinehttp

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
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
		resp.ContentLength = int64(len(compressed))
	}
	if readErr != nil && len(compressed) == 0 {
		restore()
		return
	}

	if limit <= 0 {
		limit = defaultDecodedBodyLimit
	}
	// A body may be several gzip members, and a live scan decodes all of them, so
	// they are read as one stream first. A dump whose stream is followed by stray
	// bytes - a trailing CRLF a tool appended - fails that read; the members
	// before those bytes are still the body, so the first member is read instead
	// of throwing the body away.
	decoded, ok := readGzipBody(compressed, limit, true)
	if !ok {
		decoded, ok = readGzipBody(compressed, limit, false)
	}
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

// readGzipBody reads a gzip body up to limit bytes. With allMembers the whole
// stream is read, so every member is decoded; without it only the first member
// is, which is what a stream followed by stray bytes leaves to read.
func readGzipBody(compressed []byte, limit int64, allMembers bool) ([]byte, bool) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, false
	}
	defer func() { _ = reader.Close() }()
	reader.Multistream(allMembers)

	decoded, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		// A stream cut short decodes partly and then fails. The bytes that decoded
		// are not the body the server sent, so they are dropped rather than kept
		// as a half body, unless the limit already stopped the read: a body past
		// the limit is a page cut at the limit, not a failed stream.
		if int64(len(decoded)) < limit {
			return nil, false
		}
	}
	return decoded, true
}
