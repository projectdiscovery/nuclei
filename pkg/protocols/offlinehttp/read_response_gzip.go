package offlinehttp

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
)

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
func decodeSavedBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	// A comma-separated list of encodings is applied in order and the transport
	// leaves all of them alone, so only a single gzip encoding is decoded here.
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		return
	}

	compressed, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		_ = closeErr
	}
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(compressed))
		return
	}

	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(compressed))
		return
	}
	decoded, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err != nil || closeErr != nil {
		// A truncated gzip stream decodes partly and then fails. Keep the bytes
		// that are there rather than a half-decoded body: a partial decode
		// would match on text the server never sent as one response.
		resp.Body = io.NopCloser(bytes.NewReader(compressed))
		return
	}

	resp.Body = io.NopCloser(bytes.NewReader(decoded))
	resp.ContentLength = int64(len(decoded))
	// The transport reports a decompressed response without these headers, and
	// a template reading the header part sees the same thing offline as live.
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Uncompressed = true
}
