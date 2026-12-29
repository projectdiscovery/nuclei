package dataformat

import (
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/clbanning/mxj/v2"
)

// XML is an XML encoder
type XML struct{}

// NewXML returns a new XML encoder
func NewXML() *XML {
	return &XML{}
}

// IsType returns true if the data is XML encoded
func (x *XML) IsType(data string) bool {
	return strings.HasPrefix(data, "<") && strings.HasSuffix(data, ">")
}

// Encode encodes the data into XML format
func (x *XML) Encode(data KV) (string, error) {
	var header string
	if value, ok := data.Get("#_xml_header").(string); ok {
		header = value
	}
	// a document decoded from XML is written back into its own text, which
	// keeps its namespace prefixes, declarations, order, comments and CDATA
	source := loadXMLSource(data)
	if source != nil {
		if out, ok := source.apply(data); ok {
			return out, nil
		}
	}
	// encode a copy without the header key, the caller reuses data for the
	// next fuzzed request and must keep the XML declaration
	body := make(map[string]interface{}, len(data.Map))
	for key, value := range data.Map {
		if key == "#_xml_header" || key == xmlSourceKey {
			continue
		}
		body[key] = escapeXMLValues(value, strings.HasPrefix(key, "-"))
	}
	if source != nil {
		source.restoreDeclarations(body)
	}
	marshalled, err := mxj.Map(body).Xml()
	if err != nil {
		return "", err
	}
	if header != "" {
		return fmt.Sprintf("<?%s?>%s", header, string(marshalled)), nil
	}
	return string(marshalled), err
}

// RawXML is a value that Encode writes as is. Fuzzed values use it so that a
// payload carrying markup, such as an XInclude or XXE probe, reaches the target
// unchanged, while the values Decode returned are escaped again.
type RawXML string

var (
	xmlTextEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	xmlAttrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
)

// EscapeXML escapes a decoded text or, when attribute is set, attribute value
// the way Encode writes it.
func EscapeXML(value string, attribute bool) string {
	if attribute {
		return xmlAttrEscaper.Replace(value)
	}
	return xmlTextEscaper.Replace(value)
}

// IsXMLMarkup reports whether value is XML markup that Encode should write as
// is rather than escape. Complete markup and partial markup fragments such as
// tag breakouts, entity references and CDATA sections count as markup. Plain
// text with bare ampersands or angle brackets is not markup.
func IsXMLMarkup(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<!DOCTYPE") {
		return true
	}
	decoder := xml.NewDecoder(strings.NewReader(value))
	depth := 0
	sawMarkup := false
	failed := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			failed = true
			break
		}
		switch token.(type) {
		case xml.StartElement:
			depth++
			sawMarkup = true
		case xml.EndElement:
			depth--
		case xml.Directive, xml.ProcInst, xml.Comment:
			sawMarkup = true
		}
	}
	if !failed && depth == 0 && (sawMarkup || hasCDATASection(value)) {
		return true
	}
	entities, bare := scanEntityReferences(value)
	if bare {
		return false
	}
	return entities || hasMarkupTag(value)
}

func hasCDATASection(value string) bool {
	start := strings.Index(value, "<![CDATA[")
	if start < 0 {
		return false
	}
	return strings.Contains(value[start+len("<![CDATA["):], "]]>")
}

// scanEntityReferences reports whether value has an entity reference and
// whether it has an ampersand that does not start one.
func scanEntityReferences(value string) (seen, bare bool) {
	for i := 0; i < len(value); i++ {
		if value[i] != '&' {
			continue
		}
		end := entityReferenceEnd(value, i)
		if end < 0 {
			bare = true
			continue
		}
		seen = true
		i = end - 1
	}
	return seen, bare
}

func entityReferenceEnd(value string, start int) int {
	i := start + 1
	if i >= len(value) {
		return -1
	}
	if value[i] == '#' {
		i++
		if i < len(value) && (value[i] == 'x' || value[i] == 'X') {
			i++
			digits := i
			for i < len(value) && isXMLHexDigit(value[i]) {
				i++
			}
			if i == digits {
				return -1
			}
		} else {
			digits := i
			for i < len(value) && value[i] >= '0' && value[i] <= '9' {
				i++
			}
			if i == digits {
				return -1
			}
		}
	} else {
		if !isXMLNameStart(value[i]) {
			return -1
		}
		i++
		for i < len(value) && isXMLNameChar(value[i]) {
			i++
		}
	}
	if i < len(value) && value[i] == ';' {
		return i + 1
	}
	return -1
}

func isXMLHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isXMLNameStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == ':'
}

func isXMLNameChar(c byte) bool {
	return isXMLNameStart(c) || c >= '0' && c <= '9' || c == '-' || c == '.'
}

// hasMarkupTag reports whether value contains a tag start that opens an XML
// tag or template tag, with a closing angle bracket after it.
func hasMarkupTag(value string) bool {
	for i := 0; i+1 < len(value); i++ {
		if value[i] != '<' {
			continue
		}
		c := value[i+1]
		if !isXMLNameStart(c) && c != '/' && c != '!' && c != '?' && c != '$' {
			continue
		}
		if strings.IndexByte(value[i+1:], '>') >= 0 {
			return true
		}
	}
	return false
}

// escapeXMLValues returns a copy of value with its strings escaped for XML.
// Decode stores element text and attribute values unescaped and mxj writes
// them back as they are, so a value such as "a &amp; b" would otherwise
// produce a document the target cannot parse. Attribute keys carry mxj's "-"
// prefix and are written in double quotes. RawXML values are left as they are.
func escapeXMLValues(value interface{}, attribute bool) interface{} {
	switch v := value.(type) {
	case string:
		return EscapeXML(v, attribute)
	case RawXML:
		return string(v)
	case map[string]interface{}:
		escaped := make(map[string]interface{}, len(v))
		for key, item := range v {
			escaped[key] = escapeXMLValues(item, strings.HasPrefix(key, "-"))
		}
		return escaped
	case []interface{}:
		escaped := make([]interface{}, len(v))
		for i, item := range v {
			escaped[i] = escapeXMLValues(item, attribute)
		}
		return escaped
	default:
		return value
	}
}

var xmlHeader = regexp.MustCompile(`\<\?(.*)\?\>`)

// Decode decodes the data from XML format
func (x *XML) Decode(data string) (KV, error) {
	var prefixStr string
	prefix := xmlHeader.FindAllStringSubmatch(data, -1)
	if len(prefix) > 0 {
		prefixStr = prefix[0][1]
	}

	decoded, err := mxj.NewMapXml([]byte(data))
	if err != nil {
		return KV{}, err
	}
	decoded["#_xml_header"] = prefixStr
	// record where each decoded value sits in the document, so Encode writes a
	// changed value back in place instead of rebuilding the document
	if root, ok := parseXMLTree(data); ok {
		source := &xmlSource{raw: data, spans: make(map[string]xmlSpan), values: make(map[string]string), decls: make(map[string]string), content: make(map[string]xmlSpan)}
		for key, value := range decoded {
			if key == "#_xml_header" {
				continue
			}
			decoded[key] = collectXMLSpans(root, value, key, source)
		}
		if encoded, err := source.record(); err == nil {
			decoded[xmlSourceKey] = encoded
		}
	}
	return KVMap(decoded), nil
}

// Name returns the name of the encoder
func (x *XML) Name() string {
	return XMLDataFormat
}
