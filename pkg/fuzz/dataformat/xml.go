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
	// encode a copy without the header key, the caller reuses data for the
	// next fuzzed request and must keep the XML declaration
	body := make(map[string]interface{}, len(data.Map))
	for key, value := range data.Map {
		if key == "#_xml_header" {
			continue
		}
		body[key] = escapeXMLValues(value, strings.HasPrefix(key, "-"))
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

// IsXMLMarkup reports whether value is complete XML markup that Encode should
// write as is rather than escape. Plain text with stray angle brackets, an
// incomplete tag, or bare ampersands is not markup.
func IsXMLMarkup(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<!DOCTYPE") {
		return true
	}
	if strings.Contains(value, "<![CDATA[") && strings.HasSuffix(trimmed, "]]>") {
		return true
	}
	decoder := xml.NewDecoder(strings.NewReader(value))
	depth := 0
	sawMarkup := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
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
	if depth != 0 {
		return false
	}
	if sawMarkup {
		return true
	}
	return strings.Contains(value, "&") && strings.Contains(value, ";")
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
	return KVMap(decoded), nil
}

// Name returns the name of the encoder
func (x *XML) Name() string {
	return XMLDataFormat
}
