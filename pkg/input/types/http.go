package types

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
	"github.com/projectdiscovery/utils/conversion"
	mapsutil "github.com/projectdiscovery/utils/maps"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
)

var (
	_ json.JSONCodec = &RequestResponse{}
)

// RequestResponse is a struct containing request and response
// obtained from one of the input formats.
// this struct can be considered as pd standard for request and response
type RequestResponse struct {
	// Timestamp is the timestamp of the request
	// Timestamp string `json:"timestamp"`
	// URL is the URL of the request
	URL urlutil.URL `json:"url"`
	// Request is the request of the request
	Request *HttpRequest `json:"request"`
	// Response is the response of the request
	Response *HttpResponse `json:"response"`
	// PathParams maps 1-based path segment indices (e.g. "3") to parameter
	// names (e.g. "book_title") when sourced from structured specs such as OpenAPI.
	PathParams map[string]string `json:"path_params,omitempty"`

	// unexported / internal fields
	// lazy build request
	req    *retryablehttp.Request `json:"-"`
	reqErr error                  `json:"-"`
	once   sync.Once              `json:"-"`
}

// Clone clones the request response
func (rr *RequestResponse) Clone() *RequestResponse {
	cloned := &RequestResponse{
		URL: *rr.URL.Clone(),
	}
	if rr.Request != nil {
		cloned.Request = rr.Request.Clone()
	}
	if rr.Response != nil {
		cloned.Response = rr.Response.Clone()
	}
	if len(rr.PathParams) > 0 {
		cloned.PathParams = maps.Clone(rr.PathParams)
	}
	return cloned
}

// BuildRequest builds a retryablehttp request from the request response
func (rr *RequestResponse) BuildRequest() (*retryablehttp.Request, error) {
	rr.once.Do(func() {
		// Request is optional: UnmarshalJSON only populates it when a "request"
		// key is present, so an entry carrying just a "url" leaves it nil.
		// Dereferencing it below would panic with a nil pointer instead of
		// surfacing a usable error, taking the whole scan down.
		if rr.Request == nil {
			rr.reqErr = fmt.Errorf("could not create request: no request in request response")
			return
		}
		urlx := rr.URL.Clone()
		var body io.Reader = nil
		if rr.Request.Body != "" {
			body = strings.NewReader(rr.Request.Body)
		}
		req, err := retryablehttp.NewRequestFromURL(rr.Request.Method, urlx, body)
		if err != nil {
			rr.reqErr = fmt.Errorf("could not create request: %s", err)
			return
		}
		rr.Request.Headers.Iterate(func(k, v string) bool {
			req.Header.Add(k, v)
			return true
		})
		if req.Header.Get("User-Agent") == "" {
			userAgent := useragent.PickRandom()
			req.Header.Set("User-Agent", userAgent.Raw)
		}
		rr.req = req
	})
	return rr.req, rr.reqErr
}

// To be implemented in the future
// func (rr *RequestResponse) BuildUnsafeRequest()

// ID returns a unique id/hash for request response
func (rr *RequestResponse) ID() string {
	var buff bytes.Buffer
	buff.WriteString(rr.URL.String())
	if rr.Request != nil {
		buff.WriteString(rr.Request.ID())
	}
	if rr.Response != nil {
		buff.WriteString(rr.Response.ID())
	}
	val := sha256.Sum256(buff.Bytes())
	return string(val[:])
}

// MarshalJSON marshals the request response to json
func (rr *RequestResponse) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	m["url"] = rr.URL.String()
	// Request and Response are optional (UnmarshalJSON only reads the keys when
	// present), so nil pointers omit their keys instead of emitting "null".
	//
	// The pre-marshaled bytes must be wrapped as json.Message: encoding/json
	// (and sonic) encode a bare []byte as a base64 *string*, which this type's
	// own UnmarshalJSON — expecting a JSON object — cannot decode, breaking the
	// json.JSONCodec round-trip contract asserted above.
	if rr.Request != nil {
		reqBin, err := json.Marshal(rr.Request)
		if err != nil {
			return nil, err
		}
		m["request"] = json.Message(reqBin)
	}
	if rr.Response != nil {
		respBin, err := json.Marshal(rr.Response)
		if err != nil {
			return nil, err
		}
		m["response"] = json.Message(respBin)
	}
	if len(rr.PathParams) > 0 {
		pathParamsBin, err := json.Marshal(rr.PathParams)
		if err != nil {
			return nil, err
		}
		m["path_params"] = json.Message(pathParamsBin)
	}
	return json.Marshal(m)
}

// UnmarshalJSON unmarshals the request response from json
func (rr *RequestResponse) UnmarshalJSON(data []byte) error {
	var m map[string]json.Message
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	urlStrRaw, ok := m["url"]
	if !ok {
		return fmt.Errorf("missing url in request response")
	}
	var urlStr string
	if err := json.Unmarshal(urlStrRaw, &urlStr); err != nil {
		return err
	}
	parsed, err := urlutil.ParseAbsoluteURL(urlStr, false)
	if err != nil {
		return err
	}
	rr.URL = *parsed

	reqBin, ok := m["request"]
	if ok {
		var req HttpRequest
		if err := json.Unmarshal(reqBin, &req); err != nil {
			return err
		}
		rr.Request = &req
	}

	respBin, ok := m["response"]
	if ok {
		var resp HttpResponse
		if err := json.Unmarshal(respBin, &resp); err != nil {
			return err
		}
		rr.Response = &resp
	}

	pathParamsBin, ok := m["path_params"]
	if ok {
		var pathParams map[string]string
		if err := json.Unmarshal(pathParamsBin, &pathParams); err != nil {
			return err
		}
		if len(pathParams) > 0 {
			rr.PathParams = pathParams
		}
	}
	return nil
}

// HttpRequest is a struct containing the http request
type HttpRequest struct {
	// method of the request
	Method string `json:"method"`
	// headers of the request
	Headers mapsutil.OrderedMap[string, string] `json:"headers"`
	// body of the request
	Body string `json:"body"`
	// raw request (includes everything including method, headers, body, etc)
	Raw string `json:"raw"`
}

// ID returns a unique id/hash for raw request
func (hr *HttpRequest) ID() string {
	val := sha256.Sum256([]byte(hr.Raw))
	return string(val[:])
}

// Clone clones the request
func (hr *HttpRequest) Clone() *HttpRequest {
	return &HttpRequest{
		Method:  hr.Method,
		Headers: hr.Headers.Clone(),
		Body:    hr.Body,
		Raw:     hr.Raw,
	}
}

type HttpResponse struct {
	// status code of the response
	StatusCode int `json:"status_code"`
	// headers of the response
	Headers mapsutil.OrderedMap[string, string] `json:"headers"`
	// body of the response
	Body string `json:"body"`
	// raw response (includes everything including status code, headers, body, etc)
	Raw string `json:"raw"`
}

// Id returns a unique id/hash for raw response
func (hr *HttpResponse) ID() string {
	val := sha256.Sum256([]byte(hr.Raw))
	return string(val[:])
}

// Clone clones the response
func (hr *HttpResponse) Clone() *HttpResponse {
	return &HttpResponse{
		StatusCode: hr.StatusCode,
		Headers:    hr.Headers.Clone(),
		Body:       hr.Body,
		Raw:        hr.Raw,
	}
}

// ParseRawRequest parses a raw request from a string
// and returns the request and response object
// Note: it currently does not parse response and is meant to be added manually since its a optional field
func ParseRawRequest(raw string) (rr *RequestResponse, err error) {
	protoReader := textproto.NewReader(bufio.NewReader(strings.NewReader(raw)))
	methodLine, err := protoReader.ReadLine()
	if err != nil {
		return nil, fmt.Errorf("failed to read method line: %s", err)
	}
	rr = &RequestResponse{
		Request: &HttpRequest{},
	}
	/// must contain at least 3 parts
	// The parts are separated by a run of spaces in practice, not by exactly one:
	// a capture with two spaces between the method and the target put the target
	// at an empty part, and the request was rebuilt against the root of the host
	// with its path and query silently gone.
	parts := strings.FieldsFunc(methodLine, func(r rune) bool { return r == ' ' || r == '\t' })
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid method line: %s", methodLine)
	}
	method := parts[0]
	rr.Request.Method = method

	// the request target is normally an origin-form path, but proxy captures and
	// .http files use the absolute form, which already carries the authority
	var urlx *urlutil.URL
	target := parts[1]
	// path of the request target as written, without query or fragment
	rawPath := target
	if i := strings.IndexAny(rawPath, "?#"); i >= 0 {
		rawPath = rawPath[:i]
	}
	if stringsutil.HasPrefixAnyI(target, urlutil.HTTP+urlutil.SchemeSeparator, urlutil.HTTPS+urlutil.SchemeSeparator) {
		// urlutil.ParseAbsoluteURL only accepts lowercase schemes; preserve the
		// remainder of the request target unchanged.
		if scheme, rest, ok := strings.Cut(target, urlutil.SchemeSeparator); ok {
			target = strings.ToLower(scheme) + urlutil.SchemeSeparator + rest
		}
		urlx, err = urlutil.ParseAbsoluteURL(target, true)
		// the path starts after the authority
		_, authorityAndPath, _ := strings.Cut(rawPath, urlutil.SchemeSeparator)
		if i := strings.IndexByte(authorityAndPath, '/'); i >= 0 {
			rawPath = authorityAndPath[i:]
		} else {
			rawPath = ""
		}
	} else {
		urlx, err = urlutil.ParseRawRelativePath(target, true)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse url: %s", err)
	}
	// keep the path as written in the request target so percent-escapes such
	// as %2F or %2520 are neither decoded nor escaped again later
	if strings.HasPrefix(rawPath, "/") {
		asWritten := rawPath
		// escape bytes RawPath cannot carry literally so valid escapes next to
		// them stay on the wire and are not escaped again
		rawPath = escapeRawPath(rawPath)
		urlx.RawPath = rawPath
		// origin-form targets leave Path as written; decode it so Path and
		// RawPath agree and the request line sends RawPath unchanged
		if urlx.Path == asWritten {
			if decoded, err := url.PathUnescape(rawPath); err == nil {
				urlx.Path = decoded
			}
		}
	}
	rr.URL = *urlx

	// parse headers
	rr.Request.Headers = mapsutil.NewOrderedMap[string, string]()
	for {
		line, err := protoReader.ReadLine()
		if err != nil {
			return nil, fmt.Errorf("failed to read header line: %s", err)
		}
		if line == "" {
			// end of headers next is body
			break
		}
		key, value, found := strings.Cut(line, ":")
		if !found || key == "" {
			return nil, fmt.Errorf("invalid header line: %s", line)
		}
		value = strings.TrimSpace(value)
		// Host carries the authority rather than request metadata, and callers
		// read it off the URL: retryablehttp derives the wire Host from there,
		// and keeping it in the header map would expose it to header fuzzing as
		// if it were an ordinary header.
		if strings.EqualFold(key, "Host") {
			// an absolute request target takes precedence over the Host header
			if rr.URL.Host == "" {
				rr.URL.Host = value
			}
			continue
		}
		addRawHeader(&rr.Request.Headers, key, value)
	}

	// parse body
	rr.Request.Body = ""
	var buff bytes.Buffer
	_, err = buff.ReadFrom(protoReader.R)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to read body: %s", err)
	}
	if buff.Len() > 0 {
		length, declared := contentLength(rr.Request.Headers)
		rr.Request.Body = bodyFromCapture(buff.Bytes(), length, declared)
	}

	// set raw request
	rr.Request.Raw = raw
	return rr, nil
}

// contentLength returns the length the request declares and whether it declares
// one. A value that is not a non-negative decimal number is not a length this
// parser can measure the body against.
func contentLength(headers mapsutil.OrderedMap[string, string]) (int64, bool) {
	var length int64
	seen := false
	for _, key := range headers.GetKeys() {
		if !strings.EqualFold(key, "Content-Length") {
			continue
		}
		value, _ := headers.Get(key)
		value = strings.TrimSpace(value)
		// Only ASCII digits are a length: ParseInt also takes a leading sign, and
		// "-0" would then declare a zero-length body for a request that has one.
		if value == "" || strings.Trim(value, "0123456789") != "" {
			return 0, false
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, false
		}
		// Two headers that disagree describe no body this parser can measure
		// against, so the trailing-newline rule applies instead of the first one
		// winning silently.
		if seen && n != length {
			return 0, false
		}
		length, seen = n, true
	}
	return length, seen
}

// bodyFromCapture returns the body a captured request carries. A request that
// declares its length carries exactly that many bytes: a capture stored in a
// file often ends with the newline that ends the file rather than the body, and
// cutting to the declared length drops that newline and nothing else. Trimming
// trailing newlines instead lost the byte of a body that ends in one, so the
// replayed request carried a body shorter than its own Content-Length. A
// capture that holds fewer bytes than it declares is kept as it arrived.
//
// Without a declared length there is nothing to measure against, so the trailing
// newlines a file format adds are removed as before. The same holds when the
// bytes past the declared length are more than line endings: the body was
// edited without updating its Content-Length, and cutting it would drop data.
func bodyFromCapture(captured []byte, length int64, declared bool) string {
	if !declared {
		return conversion.String(trimTrailingNewlines(captured))
	}
	if int64(len(captured)) > length {
		if strings.Trim(conversion.String(captured[length:]), "\r\n") != "" {
			return conversion.String(trimTrailingNewlines(captured))
		}
		captured = captured[:length]
	}
	return conversion.String(captured)
}

// trimTrailingNewlines removes the line ending a file format adds after the last
// line of a request body.
func trimTrailingNewlines(bin []byte) []byte {
	if len(bin) > 0 && bin[len(bin)-1] == '\n' {
		bin = bin[:len(bin)-1]
	}
	if len(bin) > 0 && (bin[len(bin)-1] == '\r' || bin[len(bin)-1] == '\n') {
		bin = bin[:len(bin)-1]
	}
	return bin
}

// ParseRawRequestWithURL parses a raw request from a string with given url
func ParseRawRequestWithURL(raw, url string) (rr *RequestResponse, err error) {
	rr, err = ParseRawRequest(raw)
	if err != nil {
		return nil, err
	}
	urlx, err := urlutil.ParseAbsoluteURL(url, false)
	if err != nil {
		return nil, err
	}
	rr.URL = *urlx
	return rr, nil
}

// addRawHeader adds one header line to headers. The map holds one value per
// name, so a repeated Cookie line, in any letter case, is joined to the
// earlier one with "; " instead of replacing it: HTTP/2 clients often send
// cookies as several cookie lines (RFC 9113 section 8.2.3). Other headers keep
// the previous behavior, where a repeated line replaces the earlier value;
// joining single-valued headers such as Content-Length would make them
// invalid.
func addRawHeader(headers *mapsutil.OrderedMap[string, string], key, value string) {
	if strings.EqualFold(key, "Cookie") {
		for _, existingKey := range headers.GetKeys() {
			if !strings.EqualFold(existingKey, "Cookie") {
				continue
			}
			existing, _ := headers.Get(existingKey)
			headers.Set(existingKey, existing+"; "+value)
			return
		}
	}
	headers.Set(key, value)
}

// escapeRawPath escapes every byte that net/url.URL.RawPath does not accept
// literally as percent triplets. Valid %XX escapes stay as written, a bare or
// incomplete % becomes %25, and all other rejected bytes are escaped as %XX.
func escapeRawPath(s string) string {
	isHex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	// validEncoded allows RFC 3986 unreserved and sub-delims, ':', '@', '/',
	// '[', ']' and percent triplets. Every other byte must be escaped.
	canCarry := func(c byte) bool {
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			return true
		case c == '-', c == '_', c == '.', c == '~':
			return true
		case c == '!', c == '$', c == '&', c == '\'', c == '(', c == ')', c == '*', c == '+', c == ',', c == ';', c == '=', c == ':', c == '@':
			return true
		case c == '/', c == '[', c == ']':
			return true
		}
		return false
	}
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
				b.WriteByte(c)
				continue
			}
			b.WriteString("%25")
			continue
		}
		if canCarry(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}
