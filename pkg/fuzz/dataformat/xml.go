package dataformat

import (
	"encoding/xml"
	"fmt"
	"io"
	"sort"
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
	var prolog string
	if value, ok := data.Get("#_xml_header").(string); ok {
		prolog = value
	}
	// encode a copy without the header key, the caller reuses data for the
	// next fuzzed request and must keep the XML prolog
	body := make(map[string]interface{}, len(data.Map))
	for key, value := range data.Map {
		if key == "#_xml_header" {
			continue
		}
		body[key] = escapeXMLValues(value, key == "#attr" || strings.HasPrefix(key, "-"))
	}
	var buf strings.Builder
	buf.WriteString(prolog)
	rootKeys := make([]string, 0, len(body))
	for key := range body {
		rootKeys = append(rootKeys, key)
	}
	sort.Strings(rootKeys)
	for _, key := range rootKeys {
		encodeXMLSeq(&buf, key, body[key])
	}
	return buf.String(), nil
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
			// Comments, processing instructions, and directives are not parsed
			// for entity references in XML and must be preserved verbatim.
			if key == "#comment" || key == "#procinst" || key == "#directive" {
				escaped[key] = item
				continue
			}
			escaped[key] = escapeXMLValues(item, attribute || key == "#attr" || strings.HasPrefix(key, "-"))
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

type xmlSeqEntry struct {
	key    string
	value  interface{}
	seq    int
	hasSeq bool
}

func xmlEntrySeq(v interface{}) (int, bool) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return 0, false
	}
	seq, ok := m["#seq"].(int)
	return seq, ok
}

func sortXMLSeqEntries(entries []xmlSeqEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].hasSeq != entries[j].hasSeq {
			return entries[i].hasSeq
		}
		if entries[i].hasSeq && entries[i].seq != entries[j].seq {
			return entries[i].seq < entries[j].seq
		}
		return entries[i].key < entries[j].key
	})
}

func writeXMLScalar(buf *strings.Builder, v interface{}) {
	switch val := v.(type) {
	case string:
		buf.WriteString(val)
	case []byte:
		buf.Write(val)
	default:
		fmt.Fprintf(buf, "%v", val)
	}
}

// encodeXMLSeq serializes a MapSeq tree without panicking on mixed content
// (scalar #text alongside child elements) or newly inserted scalar values.
func encodeXMLSeq(buf *strings.Builder, key string, value interface{}) {
	switch v := value.(type) {
	case map[string]interface{}:
		switch key {
		case "#comment":
			buf.WriteString("<!--")
			if text, ok := v["#text"].(string); ok {
				buf.WriteString(text)
			}
			buf.WriteString("-->")
			return
		case "#directive":
			buf.WriteString("<!")
			if text, ok := v["#text"].(string); ok {
				buf.WriteString(text)
			}
			buf.WriteByte('>')
			return
		case "#procinst":
			buf.WriteString("<?")
			if target, ok := v["#target"].(string); ok {
				buf.WriteString(target)
			}
			if inst, ok := v["#inst"].(string); ok && inst != "" {
				buf.WriteByte(' ')
				buf.WriteString(inst)
			}
			buf.WriteString("?>")
			return
		case "#text":
			if text, ok := v["#text"]; ok && text != nil {
				writeXMLScalar(buf, text)
			}
			return
		}

		buf.WriteByte('<')
		buf.WriteString(key)

		if attrs, ok := v["#attr"].(map[string]interface{}); ok && len(attrs) > 0 {
			attrEntries := make([]xmlSeqEntry, 0, len(attrs))
			for ak, av := range attrs {
				seq, hasSeq := xmlEntrySeq(av)
				attrEntries = append(attrEntries, xmlSeqEntry{key: ak, value: av, seq: seq, hasSeq: hasSeq})
			}
			sortXMLSeqEntries(attrEntries)
			for _, a := range attrEntries {
				buf.WriteByte(' ')
				buf.WriteString(a.key)
				buf.WriteString(`="`)
				if am, ok := a.value.(map[string]interface{}); ok {
					if text, exists := am["#text"]; exists && text != nil {
						writeXMLScalar(buf, text)
					}
				} else if a.value != nil {
					writeXMLScalar(buf, a.value)
				}
				buf.WriteByte('"')
			}
		}

		children := make([]xmlSeqEntry, 0, len(v))
		var textVal interface{}
		hasText := false
		for ck, cv := range v {
			if ck == "#attr" || ck == "#seq" {
				continue
			}
			if ck == "#text" {
				switch cv.(type) {
				case map[string]interface{}, []interface{}:
					// Sequenced mixed-content text segments are sorted alongside children.
				default:
					textVal = cv
					hasText = true
					continue
				}
			}
			if list, ok := cv.([]interface{}); ok {
				for _, item := range list {
					seq, hasSeq := xmlEntrySeq(item)
					children = append(children, xmlSeqEntry{key: ck, value: item, seq: seq, hasSeq: hasSeq})
				}
				continue
			}
			seq, hasSeq := xmlEntrySeq(cv)
			children = append(children, xmlSeqEntry{key: ck, value: cv, seq: seq, hasSeq: hasSeq})
		}

		hasNonEmptyText := hasText && textVal != nil && fmt.Sprintf("%v", textVal) != ""
		if len(children) == 0 && !hasNonEmptyText {
			buf.WriteString("/>")
			return
		}

		buf.WriteByte('>')
		sortXMLSeqEntries(children)
		for _, child := range children {
			encodeXMLSeq(buf, child.key, child.value)
		}
		if hasNonEmptyText {
			writeXMLScalar(buf, textVal)
		}
		buf.WriteString("</")
		buf.WriteString(key)
		buf.WriteByte('>')
	case []interface{}:
		for _, item := range v {
			encodeXMLSeq(buf, key, item)
		}
	case nil:
		buf.WriteByte('<')
		buf.WriteString(key)
		buf.WriteString("/>")
	default:
		if key == "#text" {
			writeXMLScalar(buf, v)
			return
		}
		buf.WriteByte('<')
		buf.WriteString(key)
		buf.WriteByte('>')
		writeXMLScalar(buf, v)
		buf.WriteString("</")
		buf.WriteString(key)
		buf.WriteByte('>')
	}
}

// splitXMLProlog separates leading XML prolog tokens (whitespace, XML
// declarations, processing instructions, comments, and directives such as
// DOCTYPE) from the root element so NewMapXmlSeq can decode the root and
// Encode can restore the prolog verbatim.
func splitXMLProlog(data string) (string, string) {
	i := 0
	n := len(data)
	if strings.HasPrefix(data, "\xef\xbb\xbf") {
		i = 3
	}
	for i < n {
		start := i
		for i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
			i++
		}
		if i >= n || data[i] != '<' {
			return "", data
		}
		switch {
		case strings.HasPrefix(data[i:], "<?"):
			end := strings.Index(data[i+2:], "?>")
			if end < 0 {
				return "", data
			}
			i += 2 + end + 2
		case strings.HasPrefix(data[i:], "<!--"):
			end := strings.Index(data[i+4:], "-->")
			if end < 0 {
				return "", data
			}
			i += 4 + end + 3
		case strings.HasPrefix(data[i:], "<!") && !strings.HasPrefix(data[i:], "<![CDATA["):
			end := findXMLDirectiveEnd(data, i+2)
			if end < 0 {
				return "", data
			}
			i = end
		default:
			if start == 0 && i == 0 {
				return "", data
			}
			return data[:i], data[i:]
		}
	}
	return "", data
}

func findXMLDirectiveEnd(data string, start int) int {
	bracketDepth := 0
	var quote byte
	for i := start; i < len(data); i++ {
		if quote == 0 && strings.HasPrefix(data[i:], "<!--") {
			end := strings.Index(data[i+4:], "-->")
			if end < 0 {
				return -1
			}
			i += 4 + end + 2
			continue
		}
		c := data[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '>':
			if bracketDepth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

type xmlMixedFrame struct {
	name      string
	node      map[string]interface{}
	childIdx  map[string]int
	nextSeq   int
	hasChild  bool
	textNodes []interface{}
	text      strings.Builder
	segments  int
}

func xmlChildName(name xml.Name) string {
	if name.Space != "" {
		return name.Space + ":" + name.Local
	}
	return name.Local
}

// preserveMixedContent walks rest with encoding/xml and, for any element that
// contains both child nodes and non-empty character data, re-sequences its
// children and stores each text segment with its exact token position so
// encodeXMLSeq reproduces mixed content in original order.
func preserveMixedContent(rest string, root map[string]interface{}) {
	dec := xml.NewDecoder(strings.NewReader(rest))
	var stack []*xmlMixedFrame

	getChildMap := func(parent map[string]interface{}, key string, idxs map[string]int) map[string]interface{} {
		val, ok := parent[key]
		if !ok {
			return nil
		}
		switch c := val.(type) {
		case map[string]interface{}:
			return c
		case []interface{}:
			idx := idxs[key]
			if idx < len(c) {
				idxs[key] = idx + 1
				if m, ok := c[idx].(map[string]interface{}); ok {
					return m
				}
			}
		}
		return nil
	}

	for {
		tok, err := dec.RawToken()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := xmlChildName(t.Name)
			var node map[string]interface{}
			if len(stack) == 0 {
				if m, ok := root[name].(map[string]interface{}); ok {
					node = m
				}
			} else {
				parent := stack[len(stack)-1]
				seq := parent.nextSeq
				parent.nextSeq++
				parent.hasChild = true
				if parent.node != nil {
					node = getChildMap(parent.node, name, parent.childIdx)
					if node != nil {
						node["#seq"] = seq
					}
				}
			}
			stack = append(stack, &xmlMixedFrame{
				name:     name,
				node:     node,
				childIdx: make(map[string]int),
			})
		case xml.EndElement:
			if len(stack) == 0 {
				return
			}
			frame := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if frame.node != nil && frame.hasChild && len(frame.textNodes) > 0 {
				frame.node["#text"] = frame.textNodes
			} else if frame.node != nil && !frame.hasChild && frame.segments > 1 {
				frame.node["#text"] = frame.text.String()
			}
		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			text := string(t)
			parent := stack[len(stack)-1]
			parent.text.WriteString(text)
			parent.segments++
			if strings.TrimSpace(text) == "" {
				continue
			}
			seq := parent.nextSeq
			parent.nextSeq++
			parent.textNodes = append(parent.textNodes, map[string]interface{}{
				"#seq":  seq,
				"#text": text,
			})
		case xml.Comment:
			if len(stack) == 0 {
				continue
			}
			parent := stack[len(stack)-1]
			seq := parent.nextSeq
			parent.nextSeq++
			parent.hasChild = true
			if parent.node != nil {
				if m := getChildMap(parent.node, "#comment", parent.childIdx); m != nil {
					m["#seq"] = seq
				}
			}
		case xml.ProcInst:
			if len(stack) == 0 {
				continue
			}
			parent := stack[len(stack)-1]
			seq := parent.nextSeq
			parent.nextSeq++
			parent.hasChild = true
			if parent.node != nil {
				if m := getChildMap(parent.node, "#procinst", parent.childIdx); m != nil {
					m["#seq"] = seq
				}
			}
		case xml.Directive:
			if len(stack) == 0 {
				continue
			}
			parent := stack[len(stack)-1]
			seq := parent.nextSeq
			parent.nextSeq++
			parent.hasChild = true
			if parent.node != nil {
				if m := getChildMap(parent.node, "#directive", parent.childIdx); m != nil {
					m["#seq"] = seq
				}
			}
		}
	}
}

// Decode decodes the data from XML format
func (x *XML) Decode(data string) (KV, error) {
	// Remove the full prolog before NewMapXmlSeq; otherwise declarations,
	// comments, directives, or processing instructions before the root cause
	// NewMapXmlSeq to drop the root element or return "no root key".
	prolog, rest := splitXMLProlog(data)

	decoded, err := mxj.NewMapXmlSeq([]byte(rest))
	if err != nil {
		return KV{}, err
	}
	preserveMixedContent(rest, map[string]interface{}(decoded))
	decoded["#_xml_header"] = prolog
	return KVMap(map[string]interface{}(decoded)), nil
}

// Name returns the name of the encoder
func (x *XML) Name() string {
	return XMLDataFormat
}
