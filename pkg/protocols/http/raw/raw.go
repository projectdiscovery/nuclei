package raw

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
	"github.com/projectdiscovery/rawhttp/client"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
)

var bufferPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// Request defines a basic HTTP raw request
type Request struct {
	FullURL        string
	Method         string
	Path           string
	Data           string
	Headers        map[string]string
	UnsafeHeaders  client.Headers
	UnsafeRawBytes []byte
}

// Parse parses the raw request as supplied by the user
func Parse(request string, inputURL *urlutil.URL, unsafe, disablePathAutomerge bool) (*Request, error) {
	rawrequest, err := readRawRequest(request, unsafe)
	if err != nil {
		return nil, err
	}

	// handle full URLs first (before checking unsafe flag) to extract relative path
	lowerPath := strings.ToLower(rawrequest.Path)
	hasAbsoluteRequestTarget := strings.HasPrefix(lowerPath, "http://") || strings.HasPrefix(lowerPath, "https://")
	if hasAbsoluteRequestTarget {
		var requestTarget string
		if strings.HasPrefix(lowerPath, "http://") {
			requestTarget = "http://" + rawrequest.Path[len("http://"):]
		} else {
			requestTarget = "https://" + rawrequest.Path[len("https://"):]
		}

		urlx, err := urlutil.ParseAbsoluteURL(requestTarget, true)
		if err != nil {
			return nil, errkit.Wrapf(err, "failed to parse url %v from template", rawrequest.Path)
		}
		relPath := urlx.GetRelativePath()

		// rotate full URL with rel path
		rawrequest.Path = relPath
		if unsafe {
			cloned := inputURL.Clone()
			cloned.Path = ""
			cloned.Fragment = ""
			cloned.Params = urlutil.NewOrderedParams()
			cloned.Params.IncludeEquals = true

			if err := cloned.MergePath(relPath, true); err != nil {
				return nil, errkit.Wrapf(err, "failed to build request url for absolute target %v", requestTarget)
			}

			rawrequest.FullURL = cloned.String()

			return rawrequest, nil
		}
	}

	switch {
	// If path is empty do not tamper input url (see doc)
	// can be omitted but makes things clear
	case rawrequest.Path == "":
		if !disablePathAutomerge {
			inputURL.Params.IncludeEquals = true
			rawrequest.Path = inputURL.GetRelativePath()
		}

	// If unsafe changes must be made in raw request string itself
	case unsafe:
		prevPath := rawrequest.Path
		cloned := inputURL.Clone()
		cloned.Params.IncludeEquals = true
		unsafeRelativePath := ""
		if (cloned.Path == "" || cloned.Path == "/") && !strings.HasPrefix(prevPath, "/") {
			// Edgecase if raw unsafe request is
			// GET 1337?with=param HTTP/1.1
			if tmpurl, err := urlutil.ParseRelativePath(prevPath, true); err == nil && !tmpurl.Params.IsEmpty() {
				// if raw request contains parameters
				cloned.Params.Merge(tmpurl.Params.Encode())
				unsafeRelativePath = strings.TrimPrefix(tmpurl.Path, "/") + "?" + cloned.Params.Encode()
			} else {
				// if raw request does not contain param
				if !cloned.Params.IsEmpty() {
					unsafeRelativePath = prevPath + "?" + cloned.Params.Encode()
				} else {
					unsafeRelativePath = prevPath
				}
			}
		} else {
			// Edgecase if raw request is
			// GET / HTTP/1.1
			//use case: https://github.com/projectdiscovery/nuclei/issues/4921
			if rawrequest.Path == "/" && cloned.Path != "" {
				rawrequest.Path = ""
			}

			if disablePathAutomerge {
				cloned.Path = ""
			}
			err = cloned.MergePath(rawrequest.Path, true)
			if err != nil {
				return nil, errkit.Wrapf(err, "failed to automerge %v from unsafe template", rawrequest.Path)
			}
			unsafeRelativePath = cloned.GetRelativePath()
		}
		rawrequest.Path = cloned.GetRelativePath()
		rawrequest.UnsafeRawBytes = bytes.Replace(rawrequest.UnsafeRawBytes, []byte(prevPath), []byte(unsafeRelativePath), 1)

	default:
		cloned := inputURL.Clone()
		cloned.Params.IncludeEquals = true
		// Edgecase if raw request is
		// GET / HTTP/1.1
		//use case: https://github.com/projectdiscovery/nuclei/issues/4921
		if rawrequest.Path == "/" {
			rawrequest.Path = ""
		}

		if disablePathAutomerge {
			cloned.Path = ""
		}
		parseErr := cloned.MergePath(rawrequest.Path, true)
		if parseErr != nil {
			return nil, errkit.Wrapf(parseErr, "could not automergepath for template path %v", rawrequest.Path)
		}
		rawrequest.Path = cloned.GetRelativePath()
	}

	if !unsafe {
		if _, ok := rawrequest.HostHeader(); !ok {
			rawrequest.Headers["Host"] = inputURL.Host
		}
		cloned := inputURL.Clone()
		cloned.Params.IncludeEquals = true
		cloned.Path = ""
		_ = cloned.MergePath(rawrequest.Path, true)
		rawrequest.FullURL = cloned.String()
	}

	return rawrequest, nil
}

// ParseRawRequest parses the raw request as supplied by the user
// this function should only be used for self-contained requests
func ParseRawRequest(request string, unsafe bool) (*Request, error) {
	req, err := readRawRequest(request, unsafe)
	if err != nil {
		return nil, err
	}
	lowerPath := strings.ToLower(req.Path)
	if strings.HasPrefix(lowerPath, "http://") || strings.HasPrefix(lowerPath, "https://") {
		urlx, err := urlutil.Parse(req.Path)
		if err != nil {
			return nil, errkit.Wrapf(err, "failed to parse url %v", req.Path)
		}
		req.Path = urlx.GetRelativePath()
		req.FullURL = urlx.String()
	} else {

		if req.Path == "" {
			return nil, errkit.New("path cannot be empty in self contained request")
		}
		// given url is relative construct one using Host Header
		host, ok := req.HostHeader()
		if !ok {
			return nil, errkit.New("host header is required for relative path")
		}
		// A relative path only starts with "http" by accident ("httpbin/..."),
		// and a bare "path" without a leading slash must still join the host.
		if !strings.HasPrefix(req.Path, "/") {
			req.Path = "/" + req.Path
		}
		// Review: Current default scheme in self contained templates if relative path is provided is http
		req.FullURL = fmt.Sprintf("%s://%s%s", urlutil.HTTP, strings.TrimSpace(host), req.Path)
	}
	return req, nil
}

// reads raw request line by line following convention
func readRawRequest(request string, unsafe bool) (*Request, error) {
	rawRequest := &Request{
		Headers: make(map[string]string),
	}

	_, request = SplitAnnotations(request)

	// store body if it is unsafe request
	if unsafe {
		rawRequest.UnsafeRawBytes = []byte(request)
	}

	// parse raw request
	source := strings.NewReader(request)
	reader := bufio.NewReader(source)
	s, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("could not read request: %w", err)
	}

	parts := strings.Fields(s)
	if len(parts) > 0 {
		rawRequest.Method = parts[0]
		// Only a version token may stand in for the missing path. A substring
		// test also matched any path containing "HTTP", e.g. "GET /HTTPProxy",
		// and dropped the path.
		if len(parts) == 2 && strings.HasPrefix(parts[1], "HTTP/") {
			// When relative path is missing/ not specified it is considered that
			// request is meant to be untampered at path
			// Ex: GET HTTP/1.1
			parts = []string{parts[0], "", parts[1]}
		}
		if len(parts) < 3 && !unsafe {
			// missing a field
			return nil, fmt.Errorf("malformed request specified: %v", s)
		}

		// relative path
		if len(parts) > 1 {
			rawRequest.Path = parts[1]
		}
		// Note: raw request does not URL Encode if needed `+` should be used
		// this can be also be implemented
	}

	var multiPartRequest bool
	// Accepts all malformed headers
	for {
		line, readErr := reader.ReadString('\n')
		line = strings.TrimSpace(line)

		// An empty line ends the header block, whether it arrived with a read
		// error or not. Falling through on io.EOF stored a header named "",
		// which rawhttp serializes as a bare CRLF and so truncates the header
		// block it is supposed to be part of.
		if line == "" {
			break
		}
		if readErr != nil && readErr != io.EOF {
			break
		}

		// Declared per line on purpose. While these were reused across
		// iterations, a line carrying no colon left value holding whatever the
		// line before it had, so the previous header's value was stored under
		// this line's name and sent on the wire.
		p := strings.SplitN(line, ":", 2)
		key := p[0]
		var value string
		if len(p) > 1 {
			value = p[1]
		}
		// Header names are case-insensitive: match Content-Type exactly
		// under EqualFold so a lowercase content-type still marks the body
		// as multipart, and a lookalike name (X-Content-Type-Options)
		// cannot. The media type check is folded, so "Multipart/..." keeps
		// its trailing CRLF as much as the canonical spelling; trimming it
		// breaks the closing boundary of the multipart body.
		if strings.EqualFold(strings.TrimSpace(key), "Content-Type") && isMultipartMediaType(value) {
			multiPartRequest = true
		}

		// in case of unsafe requests multiple headers should be accepted
		// therefore use the full line as key
		_, found := rawRequest.Headers[key]
		if unsafe {
			rawRequest.UnsafeHeaders = append(rawRequest.UnsafeHeaders, client.Header{Key: line})
		}

		if unsafe && found {
			rawRequest.Headers[line] = ""
		} else {
			rawRequest.Headers[key] = strings.TrimSpace(value)
		}
		if readErr == io.EOF {
			break
		}
	}

	// Set the request body. It is sliced from the request rather than read
	// from the reader, which would copy a large body twice.
	rawRequest.Data = request[len(request)-source.Len()-reader.Buffered():]
	if !multiPartRequest {
		rawRequest.Data = strings.TrimSuffix(rawRequest.Data, "\r\n")
	}
	return rawRequest, nil

}

// SplitAnnotations splits a raw request into its annotations and the request
// that follows them. Annotations are the lines starting with "@" before the
// request line. A line starting with "@" after the request line is part of the
// request, so text rendered into the headers or the body never becomes an
// annotation.
func SplitAnnotations(request string) (annotations, rest string) {
	rest = request
	for strings.HasPrefix(rest, "@") {
		_, rest, _ = strings.Cut(rest, "\n")
	}

	return request[:len(request)-len(rest)], rest
}

// HostHeader returns the value of the Host header, matching its name
// case-insensitively like HTTP does ("host: x" is the same header as "Host: x").
// The exact "Host" spelling wins; among other spellings the lowest key in byte
// order is used, so the choice does not depend on map iteration order.
func (r *Request) HostHeader() (string, bool) {
	if v, ok := r.Headers["Host"]; ok {
		return v, true
	}
	var (
		value, found string
		ok           bool
	)
	for k, v := range r.Headers {
		if strings.EqualFold(k, "Host") && (!ok || k < found) {
			found, value, ok = k, v, true
		}
	}
	return value, ok
}

// TryFillCustomHeaders after the Host header
func (r *Request) TryFillCustomHeaders(headers []string) error {
	// Offsets found in this copy are used on r.UnsafeRawBytes, so it must keep
	// the same length: bytes.ToLower rewrites every invalid UTF-8 byte as the
	// 3-byte U+FFFD, which shifts the offsets and can run past the original.
	unsafeBytes := asciiLower(r.UnsafeRawBytes)

	// Only the header block is searched: a bare "host:" also matches
	// "X-Forwarded-Host", a "host:" inside an absolute-form request target
	// or one inside the body, and spliced the custom headers into the wrong
	// place (or, without a CRLF after it, dropped them silently).
	headerEnd := len(unsafeBytes)
	if i := bytes.Index(unsafeBytes, []byte("\r\n\r\n")); i >= 0 && i < headerEnd {
		headerEnd = i
	}
	if i := bytes.Index(unsafeBytes, []byte("\n\n")); i >= 0 && i < headerEnd {
		headerEnd = i
	}

	// The Host header line is anchored at a line start. The request line
	// always comes first, so "host:" can never sit at offset 0.
	hostHeaderIndex := bytes.Index(unsafeBytes[:headerEnd], []byte("\nhost:"))
	if hostHeaderIndex < 0 {
		return errors.New("no host header found")
	}

	// Locate the end of the Host header line. Requests written with bare LF
	// endings are as valid here as CRLF ones.
	lineEnd := bytes.IndexByte(unsafeBytes[hostHeaderIndex+1:], '\n')
	if lineEnd < 0 {
		return errors.New("no new line found at the end of host header")
	}
	insertAt := hostHeaderIndex + 1 + lineEnd + 1

	// Match the line ending of the request so the inserted headers do not
	// introduce a stray \r into a LF-only request.
	eol := "\n"
	if insertAt >= 2 && r.UnsafeRawBytes[insertAt-2] == '\r' {
		eol = "\r\n"
	}

	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.Write(r.UnsafeRawBytes[:insertAt])
	for _, header := range headers {
		buf.WriteString(header)
		buf.WriteString(eol)
	}
	buf.Write(r.UnsafeRawBytes[insertAt:])
	r.UnsafeRawBytes = append([]byte(nil), buf.Bytes()...)
	buf.Reset()
	bufferPool.Put(buf)
	return nil
}

// asciiLower returns a copy of b with the ASCII letters lowered and every other
// byte unchanged, so the copy has the length of b and the same offsets.
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// isMultipartMediaType reports whether a Content-Type header value names a
// multipart media type. Only the media type before the first ";" counts: a
// parameter such as filename="multipart/x" does not make a text/plain body
// multipart.
func isMultipartMediaType(value string) bool {
	mediaType, _, _ := strings.Cut(value, ";")
	mediaType = strings.TrimSpace(mediaType)
	return len(mediaType) >= len("multipart/") && strings.EqualFold(mediaType[:len("multipart/")], "multipart/")
}

// setHeaderFold sets headers[key] = value under the casing of key, the same
// casing the non-raw auth strategies write. A header already present under
// another casing is removed, as header names are case-insensitive and a
// differently-spelled twin must not be sent next to it.
func setHeaderFold(headers map[string]string, key, value string) {
	for k := range headers {
		if k != key && strings.EqualFold(k, key) {
			delete(headers, k)
		}
	}
	headers[key] = value
}

// ApplyAuthStrategy applies the auth strategy to the request
func (r *Request) ApplyAuthStrategy(strategy authx.AuthStrategy) {
	if strategy == nil {
		return
	}
	switch s := strategy.(type) {
	case *authx.QueryAuthStrategy:
		parsed, err := urlutil.Parse(r.FullURL)
		if err != nil {
			gologger.Error().Msgf("auth strategy failed to parse url: %s got %v", r.FullURL, err)
			return
		}
		for _, p := range s.Data.Params {
			parsed.Params.Add(p.Key, p.Value)
		}
		r.FullURL = parsed.String()
	case *authx.CookiesAuthStrategy:
		buff := bufferPool.Get().(*bytes.Buffer)
		buff.Reset()
		for _, cookie := range s.Data.Cookies {
			fmt.Fprintf(buff, "%s=%s; ", cookie.Key, cookie.Value)
		}
		if buff.Len() > 0 {
			// Merge into the existing Cookie header however its name is
			// cased, like HostHeader does: a template writing "cookie: ..."
			// must not end up with a second Cookie header.
			// Pick the target deterministically: the exact "Cookie" key,
			// otherwise the lowest matching key in byte order.
			target, found := "", false
			if _, ok := r.Headers["Cookie"]; ok {
				target, found = "Cookie", true
			} else {
				for k := range r.Headers {
					if strings.EqualFold(k, "Cookie") && (!found || k < target) {
						target, found = k, true
					}
				}
			}
			if found {
				existing := strings.TrimSuffix(strings.TrimSpace(r.Headers[target]), ";")
				configured := make(map[string]struct{}, len(s.Data.Cookies))
				for _, cookie := range s.Data.Cookies {
					configured[cookie.Key] = struct{}{}
				}
				var kept []string
				for _, part := range httputil.SplitCookieHeader(existing) {
					name, _, _ := strings.Cut(part, "=")
					name = strings.TrimSpace(name)
					if _, ok := configured[name]; ok {
						continue
					}
					if part = strings.TrimSpace(part); part != "" {
						kept = append(kept, part)
					}
				}
				existing = strings.Join(kept, "; ")
				if existing != "" {
					r.Headers[target] = existing + "; " + buff.String()
				} else {
					r.Headers[target] = buff.String()
				}
			} else {
				r.Headers["Cookie"] = buff.String()
			}
		}
		bufferPool.Put(buff)
	case *authx.HeadersAuthStrategy:
		for _, header := range s.Data.Headers {
			setHeaderFold(r.Headers, header.Key, header.Value)
		}
	case *authx.BearerTokenAuthStrategy:
		setHeaderFold(r.Headers, "Authorization", "Bearer "+s.Data.Token)
	case *authx.BasicAuthStrategy:
		setHeaderFold(r.Headers, "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(s.Data.Username+":"+s.Data.Password)))
	default:
		gologger.Warning().Msgf("[raw-request] unknown auth strategy: %T", s)
	}
}
