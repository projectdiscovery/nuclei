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
	if strings.HasPrefix(req.Path, "http") {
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
		if strings.Contains(key, "Content-Type") && strings.Contains(value, "multipart/") {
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
	unsafeBytes := bytes.ToLower(r.UnsafeRawBytes)
	// locate first host header
	hostHeaderIndex := bytes.Index(unsafeBytes, []byte("host:"))
	if hostHeaderIndex > 0 {
		// attempt to locate next newline
		newLineIndex := bytes.Index(unsafeBytes[hostHeaderIndex:], []byte("\r\n"))
		if newLineIndex > 0 {
			newLineIndex += hostHeaderIndex + 2
			// insert custom headers
			buf := bufferPool.Get().(*bytes.Buffer)
			buf.Reset()
			buf.Write(r.UnsafeRawBytes[:newLineIndex])
			for _, header := range headers {
				buf.WriteString(header)
				buf.WriteString("\r\n")
			}
			buf.Write(r.UnsafeRawBytes[newLineIndex:])
			r.UnsafeRawBytes = append([]byte(nil), buf.Bytes()...)
			buf.Reset()
			bufferPool.Put(buf)
			return nil
		}
		return errors.New("no new line found at the end of host header")
	}

	return errors.New("no host header found")
}

// setHeaderFold sets headers[key] = value, replacing the value in place when
// the header is already present under another casing: header names are
// case-insensitive, so a differently-spelled twin must not be added. When the
// header is already present under several casings, only one survives.
func setHeaderFold(headers map[string]string, key, value string) {
	retained := false
	for k := range headers {
		if !strings.EqualFold(k, key) {
			continue
		}
		if retained {
			delete(headers, k)
			continue
		}
		headers[k] = value
		retained = true
	}
	if !retained {
		headers[key] = value
	}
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
			if val, ok := r.Headers["Cookie"]; ok {
				r.Headers["Cookie"] = strings.TrimSuffix(strings.TrimSpace(val), ";") + "; " + buff.String()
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
