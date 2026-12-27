package component

import (
	"context"
	"fmt"
	"net/http"
	"net/textproto"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/dataformat"
	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
	"github.com/projectdiscovery/retryablehttp-go"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"golang.org/x/net/http/httpguts"
)

// Cookie is a component for a request cookie
type Cookie struct {
	value *Value

	req *retryablehttp.Request
}

var _ Component = &Cookie{}

// NewCookie creates a new cookie component
func NewCookie() *Cookie {
	return &Cookie{}
}

// Name returns the name of the component
func (c *Cookie) Name() string {
	return RequestCookieComponent
}

// Parse parses the component and returns the
// parsed component
func (c *Cookie) Parse(req *retryablehttp.Request) (bool, error) {
	c.req = req
	c.value = NewValue("")

	// Read the header here: req.Cookies() leaves out a cookie whose value holds
	// a quote, a backslash or a non-ASCII byte, and Rebuild would then remove it.
	parsedCookies := mapsutil.NewOrderedMap[string, any]()
	accepted := make(map[string]bool)
	for _, header := range req.Header.Values("Cookie") {
		for _, pair := range httputil.SplitCookieHeader(header) {
			name, value, _ := strings.Cut(textproto.TrimString(pair), "=")
			name = textproto.TrimString(name)
			// The transport refuses a header with control bytes, so leave that pair out.
			if name == "" || !httpguts.ValidHeaderFieldValue(pair) {
				continue
			}
			// Of cookies with the same name, one that Go accepts wins.
			if cookies, err := http.ParseCookie(name + "=" + value); err == nil && len(cookies) == 1 {
				parsedCookies.Set(name, cookies[0].Value)
				accepted[name] = true
			} else if !accepted[name] {
				parsedCookies.Set(name, value)
			}
		}
	}
	if parsedCookies.Len() == 0 {
		return false, nil
	}
	c.value.SetParsed(dataformat.KVOrderedMap(&parsedCookies), "")
	return true, nil
}

// Iterate iterates through the component
func (c *Cookie) Iterate(callback func(key string, value interface{}) error) (err error) {
	c.value.parsed.Iterate(func(key string, value any) bool {
		if isIgnoredCookieKey(key) {
			return true
		}
		if errx := callback(key, value); errx != nil {
			err = errx
			return false
		}
		return true
	})
	return
}

// isIgnoredCookieKey reports whether a cookie is in the default ignore list.
// The lists are stored in lowercase and the match ignores case, since
// fingerprint sources such as wappalyzergo lowercase cookie names.
func isIgnoredCookieKey(key string) bool {
	key = strings.ToLower(key)
	if _, ok := defaultIgnoredCookieKeys[key]; ok {
		return true
	}
	for _, prefix := range defaultIgnoredCookiePrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// SetValue sets a value in the component
// for a key
func (c *Cookie) SetValue(key string, value string) error {
	if !c.value.SetParsedValue(key, value) {
		return ErrSetValue
	}
	return nil
}

// Delete deletes a key from the component
func (c *Cookie) Delete(key string) error {
	if !c.value.Delete(key) {
		return ErrKeyNotFound
	}
	return nil
}

// Rebuild returns a new request with the
// component rebuilt
func (c *Cookie) Rebuild() (*retryablehttp.Request, error) {
	// TODO: Fix cookie duplication with auth-file
	cloned := c.req.Clone(context.Background())

	cloned.Header.Del("Cookie")
	var fields []string
	c.value.parsed.Iterate(func(key string, value any) bool {
		fields = append(fields, key+"="+fmt.Sprint(value)) // Assume the value is always a string for cookies
		return true
	})
	// Cookie.String sanitizes bytes that can be intentional fuzzing payloads.
	// Header validation still applies when the HTTP transport sends the request.
	if len(fields) > 0 {
		cloned.Header.Set("Cookie", strings.Join(fields, "; "))
	}
	httputil.SetCookieFields(cloned.Request, fields)
	return cloned, nil
}

// Clone clones current state of this component
func (c *Cookie) Clone() Component {
	return &Cookie{
		value: c.value.Clone(),
		req:   c.req.Clone(context.Background()),
	}
}
