package har

import (
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// HARFormat is an HTTP Archive (HAR 1.2) parser, the format browsers and
// proxies export captured traffic in.
type HARFormat struct {
	opts formats.InputFormatOptions
}

// New creates a new HAR parser
func New() *HARFormat {
	return &HARFormat{}
}

var _ formats.Format = &HARFormat{}

type archive struct {
	Log struct {
		Entries []entry `json:"entries"`
	} `json:"log"`
}

type entry struct {
	Request struct {
		Method   string   `json:"method"`
		URL      string   `json:"url"`
		Headers  []header `json:"headers"`
		Cookies  []cookie `json:"cookies"`
		PostData *struct {
			MimeType string      `json:"mimeType"`
			Text     *string     `json:"text"`
			Params   []postParam `json:"params"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status     int      `json:"status"`
		StatusText string   `json:"statusText"`
		Headers    []header `json:"headers"`
		Content    struct {
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

// postParam is a form field. HAR keeps fields either as text or as params.
type postParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// FileName is a pointer so an empty filename (an unselected file input) is kept
	FileName    *string `json:"fileName"`
	ContentType string  `json:"contentType"`
}

type header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// cookie is one entry of request.cookies. HAR records the cookies sent with a
// request both as a cookie header and as this list.
type cookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Name returns the name of the format
func (h *HARFormat) Name() string {
	return "har"
}

func (h *HARFormat) SetOptions(options formats.InputFormatOptions) {
	h.opts = options
}

// Parse parses the input and calls the provided callback
// function for each RawRequest it discovers.
func (h *HARFormat) Parse(input io.Reader, resultsCb formats.ParseReqRespCallback, filePath string) error {
	var har archive
	if err := json.NewDecoder(formats.SkipByteOrderMark(input)).Decode(&har); err != nil {
		return errors.Wrap(err, "could not decode har file")
	}

	for _, e := range har.Log.Entries {
		// Browsers also log data:, blob: and extension URLs, which have no
		// host to send a request to.
		if !strings.HasPrefix(e.Request.URL, "http://") && !strings.HasPrefix(e.Request.URL, "https://") {
			continue
		}
		rawRequest, err := types.ParseRawRequestWithURL(rawRequestOf(e), e.Request.URL)
		if err != nil {
			gologger.Warning().Msgf("har: Could not parse request %s: %s\n", e.Request.URL, err)
			continue
		}
		// Status 0 is a request that was blocked or never answered.
		if e.Response.Status != 0 {
			rawRequest.Response = &types.HttpResponse{Raw: rawResponseOf(e)}
		}
		resultsCb(rawRequest)
	}
	return nil
}

// rawRequestOf rebuilds the request as HTTP/1.1 with an absolute target, which
// carries the authority that HTTP/2 captures only keep in pseudo-headers.
func rawRequestOf(e entry) string {
	var b strings.Builder
	b.WriteString(e.Request.Method + " " + e.Request.URL + " HTTP/1.1\r\n")
	headers := e.Request.Headers
	var body string
	if e.Request.PostData != nil {
		var contentType string
		body, contentType = postBody(e)
		headers = withContentType(headers, contentType)
	}
	headers = withCookieHeader(headers, e.Request.Cookies)
	// The body written here can differ from the captured one: a form recorded as
	// params is rebuilt from them, and escaped differently. The declared length
	// is the one of this body, so nothing is cut and no trailing newline is
	// trimmed off it.
	headers = withDeclaredLength(headers, body)
	writeHeaders(&b, headers)
	b.WriteString(body)
	return b.String()
}

// defaultBoundary is used when a multipart capture names no boundary anywhere.
const defaultBoundary = "----NucleiHARBoundary"

// postBody returns the request body. A capture that stores the form as params
// instead of text has no text, so the body is rebuilt from the params. The
// second result is a Content-Type the outgoing request has to carry so that it
// matches the rebuilt body, or "" when the captured headers already do.
func postBody(e entry) (string, string) {
	pd := e.Request.PostData
	if pd.Text != nil {
		// The text carries the body and postData.mimeType its type, so a
		// capture that recorded no Content-Type header still gets one.
		if headerValue(e.Request.Headers, "Content-Type") != "" {
			return *pd.Text, ""
		}
		return *pd.Text, pd.MimeType
	}
	if len(pd.Params) == 0 {
		return "", ""
	}
	// The outgoing Content-Type header decides the format; postData.mimeType
	// only fills in when the header is missing.
	headerType := headerValue(e.Request.Headers, "Content-Type")
	contentType := headerType
	if contentType == "" {
		contentType = pd.MimeType
	}
	mediaType, mediaParams, _ := mime.ParseMediaType(contentType)
	if strings.EqualFold(mediaType, "multipart/form-data") {
		boundary := mediaParams["boundary"]
		override := ""
		if boundary == "" {
			_, metaParams, _ := mime.ParseMediaType(pd.MimeType)
			boundary = metaParams["boundary"]
			if boundary == "" {
				boundary = defaultBoundary
			}
			override = mime.FormatMediaType("multipart/form-data", map[string]string{"boundary": boundary})
		} else if headerType == "" {
			override = contentType
		}
		return multipartBody(pd.Params, boundary), override
	}
	values := make([]string, 0, len(pd.Params))
	for _, p := range pd.Params {
		values = append(values, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
	}
	override := ""
	if headerType == "" {
		override = "application/x-www-form-urlencoded"
	}
	return strings.Join(values, "&"), override
}

// withDeclaredLength returns headers that declare the length of the body this
// parser writes. The captured Content-Length and Transfer-Encoding describe the
// body the browser sent, which a rebuilt form no longer matches, so they are
// replaced by the length of the body that is actually sent.
func withDeclaredLength(headers []header, body string) []header {
	out := make([]header, 0, len(headers)+1)
	declared := false
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Transfer-Encoding") {
			continue
		}
		if strings.EqualFold(h.Name, "Content-Length") {
			if declared {
				continue
			}
			h.Value = strconv.Itoa(len(body))
			declared = true
		}
		out = append(out, h)
	}
	if !declared && body != "" {
		out = append(out, header{Name: "Content-Length", Value: strconv.Itoa(len(body))})
	}
	return out
}

// withContentType returns headers with Content-Type set to contentType, adding
// it when missing. An empty contentType leaves the headers as they are.
func withContentType(headers []header, contentType string) []header {
	if contentType == "" {
		return headers
	}
	out := make([]header, 0, len(headers)+1)
	replaced := false
	for _, h := range headers {
		if !replaced && strings.EqualFold(h.Name, "Content-Type") {
			h.Value = contentType
			replaced = true
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, header{Name: "Content-Type", Value: contentType})
	}
	return out
}

// withCookieHeader adds the cookies the capture listed in request.cookies when
// it wrote no cookie header of its own, so a replayed request sends the
// session it was captured with. A recorded cookie header is what went on the
// wire and is kept as it is, even when its value is empty.
func withCookieHeader(headers []header, cookies []cookie) []header {
	if len(cookies) == 0 || hasHeader(headers, "Cookie") {
		return headers
	}
	pairs := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if pair := cookiePair(c); pair != "" {
			pairs = append(pairs, pair)
		}
	}
	if len(pairs) == 0 {
		return headers
	}
	return append(headers, header{Name: "Cookie", Value: strings.Join(pairs, "; ")})
}

// cookiePair renders one recorded cookie as a Cookie header pair. A value that
// already satisfies RFC 6265 cookie-value syntax is kept as recorded, surrounding
// quotes included, so the replayed request sends the bytes that were captured.
// A value that only needs quoting is quoted; anything else falls back to the
// sanitizing form net/http produces, which drops the bytes it cannot send.
func cookiePair(c cookie) string {
	if !isCookieName(c.Name) {
		return (&http.Cookie{Name: c.Name, Value: c.Value}).String()
	}
	if isCookieOctets(c.Value) || isQuotedCookieValue(c.Value) {
		return c.Name + "=" + c.Value
	}
	if isQuotableCookieValue(c.Value) {
		return c.Name + `="` + c.Value + `"`
	}
	return (&http.Cookie{Name: c.Name, Value: c.Value}).String()
}

// isCookieName reports whether name is a token, the only shape a cookie name
// may take in a Cookie header.
func isCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(b)) {
			return false
		}
	}
	return true
}

// isCookieOctets reports whether every byte of value is a cookie-octet, which is
// the unquoted form RFC 6265 allows.
func isCookieOctets(value string) bool {
	for i := 0; i < len(value); i++ {
		if !isCookieOctet(value[i]) {
			return false
		}
	}
	return true
}

// isQuotedCookieValue reports whether value is a DQUOTE-wrapped run of
// cookie-octets, the other form RFC 6265 allows.
func isQuotedCookieValue(value string) bool {
	return len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' &&
		isCookieOctets(value[1:len(value)-1])
}

// isQuotableCookieValue reports whether value can be sent inside DQUOTEs without
// changing what a parser reads. A separator or an escape stays out of it: those
// are dropped the way net/http drops them rather than quoted into the header.
func isQuotableCookieValue(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b > 0x7e || b == '"' || b == '\\' || b == ';' {
			return false
		}
	}
	return true
}

// isCookieOctet reports whether b may appear in a cookie value unquoted.
func isCookieOctet(b byte) bool {
	switch {
	case b == 0x21, b >= 0x23 && b <= 0x2b, b >= 0x2d && b <= 0x3a, b >= 0x3c && b <= 0x5b, b >= 0x5d && b <= 0x7e:
		return true
	}
	return false
}

func multipartBody(params []postParam, boundary string) string {
	var b strings.Builder
	for _, p := range params {
		b.WriteString("--" + boundary + "\r\n")
		disposition := `form-data; name="` + quoteEscaper.Replace(p.Name) + `"`
		if p.FileName != nil {
			disposition += `; filename="` + quoteEscaper.Replace(*p.FileName) + `"`
		}
		b.WriteString("Content-Disposition: " + disposition + "\r\n")
		if p.ContentType != "" {
			b.WriteString("Content-Type: " + p.ContentType + "\r\n")
		}
		b.WriteString("\r\n" + p.Value + "\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String()
}

// quoteEscaper keeps a name or filename on one header line, the way browsers do
var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "%0D", "\n", "%0A")

func headerValue(headers []header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// hasHeader reports whether the capture recorded a header with this name,
// whatever its value. An empty value is still a header the capture wrote.
func hasHeader(headers []header, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func rawResponseOf(e entry) string {
	statusText := e.Response.StatusText
	if statusText == "" {
		statusText = http.StatusText(e.Response.Status)
	}
	var b strings.Builder
	b.WriteString("HTTP/1.1 " + strconv.Itoa(e.Response.Status) + " " + statusText + "\r\n")
	writeHeaders(&b, e.Response.Headers)
	body := e.Response.Content.Text
	if e.Response.Content.Encoding == "base64" {
		if decoded, err := base64.StdEncoding.DecodeString(body); err == nil {
			body = string(decoded)
		}
	}
	b.WriteString(body)
	return b.String()
}

func writeHeaders(b *strings.Builder, headers []header) {
	for _, h := range headers {
		// HTTP/2 pseudo-headers (:authority, :path, ...) are not headers.
		if strings.HasPrefix(h.Name, ":") {
			continue
		}
		b.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	b.WriteString("\r\n")
}
