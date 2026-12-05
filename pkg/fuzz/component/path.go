package component

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/dataformat"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Path is a component for a request Path
type Path struct {
	value *Value

	originalPath string
	req          *retryablehttp.Request
}

var _ Component = &Path{}

// NewPath creates a new URL component
func NewPath() *Path {
	return &Path{}
}

// Name returns the name of the component
func (q *Path) Name() string {
	return RequestPathComponent
}

// Parse parses the component and returns the
// parsed component
func (q *Path) Parse(req *retryablehttp.Request) (bool, error) {
	q.req = req
	// Origin-form raw request targets keep the path as written in both Path
	// and RawPath; decode Path so EscapedPath returns RawPath as it is
	// instead of escaping it again.
	u := *req.URL.URL
	if u.RawPath != "" && u.RawPath == u.Path {
		if decoded, err := url.PathUnescape(u.RawPath); err == nil {
			u.Path = decoded
		}
	}
	rawPath := u.EscapedPath()
	q.originalPath = rawPath
	q.value = NewValue("")

	split := strings.Split(rawPath, "/")
	values := make(map[string]interface{})
	for i, segment := range split {
		if segment == "" && i == 0 {
			// Skip the first empty segment from leading "/"
			continue
		}
		if segment == "" {
			// Skip any other empty segments
			continue
		}
		// Use 1-based indexing and store individual segments
		key := strconv.Itoa(len(values) + 1)
		values[key] = segment
	}
	q.value.SetParsed(dataformat.KVMap(values), "")
	return true, nil
}

// Iterate iterates through the component
func (q *Path) Iterate(callback func(key string, value interface{}) error) (err error) {
	q.value.parsed.Iterate(func(key string, value any) bool {
		if errx := callback(key, value); errx != nil {
			err = errx
			return false
		}
		return true
	})
	return
}

// SetValue sets a value in the component
// for a key
func (q *Path) SetValue(key string, value string) error {
	escaped := encodePathSegment(value)
	if !q.value.SetParsedValue(key, escaped) {
		return ErrSetValue
	}
	return nil
}

// Delete deletes a key from the component
func (q *Path) Delete(key string) error {
	if !q.value.Delete(key) {
		return ErrKeyNotFound
	}
	return nil
}

// Rebuild returns a new request with the
// component rebuilt
func (q *Path) Rebuild() (*retryablehttp.Request, error) {
	// Use the snapshot of the original path to avoid mutation across rebuilds
	originalSplit := strings.Split(q.originalPath, "/")

	// Create a new slice to hold the rebuilt segments
	rebuiltSegments := make([]string, 0, len(originalSplit))

	// Add the first empty segment (from leading "/")
	if len(originalSplit) > 0 && originalSplit[0] == "" {
		rebuiltSegments = append(rebuiltSegments, "")
	}

	// Process each segment
	segmentIndex := 1 // 1-based indexing for our stored values
	for i := 1; i < len(originalSplit); i++ {
		originalSegment := originalSplit[i]
		if originalSegment == "" {
			rebuiltSegments = append(rebuiltSegments, "")
			continue
		}

		// Check if we have a replacement for this segment
		key := strconv.Itoa(segmentIndex)
		if newValue, exists := q.value.parsed.Map.GetOrDefault(key, "").(string); exists && newValue != "" {
			rebuiltSegments = append(rebuiltSegments, newValue)
		} else {
			rebuiltSegments = append(rebuiltSegments, originalSegment)
		}
		segmentIndex++
	}

	// Join the segments back into an escaped path
	rebuiltPath := strings.Join(rebuiltSegments, "/")

	// Clone the request and update the path directly on url.URL without
	// re-parsing as a relative URL, so encoded delimiters (%3F, %23, %2F)
	// stay in the path and existing query parameters and fragments are preserved.
	cloned := q.req.Clone(context.Background())
	if decoded, err := url.PathUnescape(rebuiltPath); err == nil {
		cloned.Path = decoded
		cloned.RawPath = ""
		if cloned.EscapedPath() != rebuiltPath {
			cloned.RawPath = rebuiltPath
		}
	} else {
		cloned.Path = rebuiltPath
		cloned.RawPath = ""
	}
	return cloned, nil
}

// IsValidPercentEscape reports whether s[i:] starts with a valid %XX
// percent-encoded triplet.
func IsValidPercentEscape(s string, i int) bool {
	return i >= 0 && i < len(s)-2 && s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2])
}

// EscapeInvalidPercentEscapes escapes bare or incomplete '%' bytes as "%25"
// while leaving valid %XX triplets and all other bytes untouched so adjacent
// characters cannot turn a bare '%' into a %XX escape before SetValue encodes
// the segment.
func EscapeInvalidPercentEscapes(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	written := 0
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if IsValidPercentEscape(s, i) {
				i += 3
				continue
			}
			if b.Len() == 0 {
				b.Grow(len(s) + 2)
			}
			b.WriteString(s[written:i])
			b.WriteString("%25")
			i++
			written = i
			continue
		}
		i++
	}
	if b.Len() == 0 {
		return s
	}
	b.WriteString(s[written:])
	return b.String()
}

// encodePathSegment percent-encodes bytes that cannot appear unescaped in
// net/url.URL.RawPath while preserving valid pre-encoded %XX sequences.
func encodePathSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if IsValidPercentEscape(s, i) {
				b.WriteString(s[i : i+3])
				i += 2
				continue
			}
			b.WriteString("%25")
			continue
		}
		if isValidPathChar(c) {
			b.WriteByte(c)
			continue
		}
		const upperHex = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isValidPathChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '-', '.', '_', '~',
		'!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=',
		':', '@', '/', '[', ']':
		return true
	}
	return false
}

// Clones current state to a new component
func (q *Path) Clone() Component {
	return &Path{
		value:        q.value.Clone(),
		originalPath: q.originalPath,
		req:          q.req.Clone(context.Background()),
	}
}
