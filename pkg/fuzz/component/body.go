package component

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/dataformat"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Body is a component for a request body
type Body struct {
	value *Value

	req *retryablehttp.Request
}

var (
	_ Component      = &Body{}
	_ ValueEscaper   = &Body{}
	_ PayloadEscaper = &Body{}
)

// NewBody creates a new body component
func NewBody() *Body {
	return &Body{}
}

// Name returns the name of the component
func (b *Body) Name() string {
	return RequestBodyComponent
}

// Parse parses the component and returns the
// parsed component
func (b *Body) Parse(req *retryablehttp.Request) (bool, error) {
	if req.Body == nil {
		return false, nil
	}
	b.req = req

	contentType := req.Header.Get("Content-Type")

	data, err := io.ReadAll(req.Body)
	if err != nil {
		return false, errors.Wrap(err, "could not read body")
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	dataStr := string(data)

	if dataStr == "" {
		return false, nil
	}

	b.value = NewValue(dataStr)
	tmp := b.value.Parsed()

	switch {
	case strings.Contains(contentType, "application/json"):
		// GraphQL-over-HTTP uses application/json; prefer the GraphQL decoder
		// so variables / inline args become fuzz points instead of raw JSON.
		if graphql := dataformat.Get(dataformat.GraphqlDataFormat); graphql != nil && graphql.IsType(dataStr) {
			return b.parseBody(dataformat.GraphqlDataFormat, req)
		}
		if !tmp.IsNIL() {
			return true, nil
		}
		return b.parseBody(dataformat.JSONDataFormat, req)
	case strings.Contains(contentType, "application/xml") && tmp.IsNIL():
		return b.parseBody(dataformat.XMLDataFormat, req)
	case strings.Contains(contentType, "multipart/form-data") && tmp.IsNIL():
		return b.parseBody(dataformat.MultiPartFormDataFormat, req)
	}

	// A body is a form only when its content type says it is, or when there is
	// no content type to say otherwise. A body of another type that happens to
	// decode as form data is not a form: parsed as one, "hello world" became the
	// key "hello world" with an empty value, so the payload was sent as a new
	// parameter and the body was URL-escaped ("hello+world=<payload>") instead
	// of being replaced.
	// Without a content type there is nothing to go on but the shape of the
	// body, so a body with no content type is a form only when it carries a
	// key and a value ("a=1&b=2"); "hello world" is a value, not a form.
	formBody := isFormContentType(contentType) || (contentType == "" && strings.Contains(dataStr, "="))

	if !tmp.IsNIL() {
		return true, nil
	}

	if !formBody {
		return b.parseBody(dataformat.RawDataFormat, req)
	}

	parsed, err := b.parseBody(dataformat.FormDataFormat, req)
	if err != nil {
		gologger.Warning().Msgf("Could not parse body as form data: %s\n", err)
		return b.parseBody(dataformat.RawDataFormat, req)
	}
	return parsed, err
}

// isFormContentType reports whether contentType says the body is form encoded.
// The media type is case insensitive and parameters after it ("; charset=...")
// are not part of it.
func isFormContentType(contentType string) bool {
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = contentType[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(contentType), "application/x-www-form-urlencoded")
}

// parseBody parses a body with a custom decoder
func (b *Body) parseBody(decoderName string, req *retryablehttp.Request) (bool, error) {
	var decoder dataformat.DataFormat
	if decoderName == dataformat.MultiPartFormDataFormat {
		// multipart has per-request state (boundary, file metadata) so we need
		// a fresh instance to avoid concurrent writes to the global singleton
		mpf := dataformat.NewMultiPartForm()
		if err := mpf.ParseBoundary(req.Header.Get("Content-Type")); err != nil {
			return false, errors.Wrap(err, "could not parse boundary")
		}
		decoder = mpf
	} else {
		decoder = dataformat.Get(decoderName)
	}
	decoded, err := decoder.Decode(b.value.String())
	if err != nil {
		return false, errors.Wrap(err, "could not decode raw")
	}
	b.value.SetParsed(decoded, decoder.Name())
	b.value.encoder = decoder
	return true, nil
}

// Iterate iterates through the component
func (b *Body) Iterate(callback func(key string, value interface{}) error) (errx error) {
	b.value.parsed.Iterate(func(key string, value any) bool {
		if strings.HasPrefix(key, "#_") {
			return true
		}
		if b.value.dataFormat == dataformat.XMLDataFormat && !xmlFuzzable(key, value) {
			return true
		}
		if err := callback(key, value); err != nil {
			errx = err
			return false
		}
		return true
	})
	return
}

// xmlFuzzable reports whether a flattened MapSeq XML key points to element
// text, a repeated element list containing text nodes, or a non-namespace
// attribute value rather than MapSeq bookkeeping (#seq, #comment, #procinst,
// #directive) or xmlns declarations.
func xmlFuzzable(key string, value any) bool {
	parts := strings.Split(key, flatOpts.Delimiter)
	for _, p := range parts {
		if p == "xmlns" || strings.HasPrefix(p, "xmlns:") || p == "#comment" || p == "#procinst" || p == "#directive" {
			return false
		}
	}
	if parts[len(parts)-1] == "#text" {
		return true
	}
	if list, ok := value.([]interface{}); ok && len(list) > 0 {
		if m, ok := list[len(list)-1].(map[string]interface{}); ok {
			_, hasText := m["#text"]
			return hasText
		}
	}
	return false
}

// SetValue sets a value in the component
func (b *Body) SetValue(key string, value string) error {
	if !b.value.SetParsedValue(key, value) {
		return ErrSetValue
	}
	return nil
}

// SetRawValue sets a value that is already in the form the body encoder writes
func (b *Body) SetRawValue(key string, value string) error {
	if !b.value.SetRawParsedValue(key, value) {
		return ErrSetValue
	}
	return nil
}

// EscapeValue escapes a decoded value of key the way the body encoder writes it
func (b *Body) EscapeValue(key, value string) string {
	if b.value == nil {
		return value
	}
	return b.value.Escape(key, value)
}

// EscapePayload escapes a plain payload of key the way the body encoder writes
// it, while markup payloads are kept as is
func (b *Body) EscapePayload(key, value string) string {
	if b.value == nil {
		return value
	}
	return b.value.EscapePayload(key, value)
}

// Delete deletes a key from the component
func (b *Body) Delete(key string) error {
	if !b.value.Delete(key) {
		return ErrKeyNotFound
	}
	return nil
}

// Rebuild returns a new request with the
// component rebuilt
func (b *Body) Rebuild() (*retryablehttp.Request, error) {
	encoded, err := b.value.Encode()
	if err != nil {
		return nil, errors.Wrap(err, "could not encode body")
	}
	cloned := b.req.Clone(context.Background())
	httpbody.SetString(cloned, encoded)
	cloned.Header.Set("Content-Length", strconv.Itoa(len(encoded)))
	return cloned, nil
}

func (b *Body) Clone() Component {
	return &Body{
		value: b.value.Clone(),
		req:   b.req.Clone(context.Background()),
	}
}
