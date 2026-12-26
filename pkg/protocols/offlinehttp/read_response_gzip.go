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

	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		restore()
		return
	}
	// A dump whose gzip stream is followed by stray bytes - a trailing CRLF, a
	// second member - decodes its first member and then fails. The first member
	// is the body the server sent, so it is kept rather than thrown away.
	reader.Multistream(false)
	if limit <= 0 {
		limit = defaultDecodedBodyLimit
	}
	decoded, decodeErr := io.ReadAll(io.LimitReader(reader, limit+1))
	closeErr := reader.Close()
	if decodeErr != nil || closeErr != nil || int64(len(decoded)) > limit {
		if int64(len(decoded)) > limit {
			// A body that decodes past the limit is kept up to it: a scan reads a
			// body up to its own limit live too, and the rest would not be read.
			decoded = decoded[:limit]
		} else {
			restore()
			return
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(decoded))
	// The transport reports a decompressed response with an unknown length, and
	// the dump of it therefore carries no Content-Length, as a live one does not.
	resp.ContentLength = -1
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Uncompressed = true
}
