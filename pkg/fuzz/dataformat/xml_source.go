package dataformat

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// xmlSourceKey carries the document a body was decoded from, and where each of
// its values sits in it, through the map the fuzzer edits. It is never written
// to a request: Encode reads it, and Body.Iterate skips "#_" keys.
const xmlSourceKey = "#_xml_source"

// xmlPathSeparator joins the segments of a value's path in the decoded map. A
// value is addressed by the element names around it, "-" for an attribute and
// "#text" for an element's text, the way mxj names them.
const xmlPathSeparator = "\x00"

// xmlSelfClosing marks the span of the "/>" that ends an empty element, in the
// place of an attribute delimiter.
const xmlSelfClosing = '/'

// xmlSource is the document an XML body was decoded from, with the byte range
// of every value in it. A document written back through it keeps its namespace
// prefixes, declarations, element order, comments and CDATA sections, and only
// the values the fuzzer changed are written again.
type xmlSource struct {
	raw    string
	spans  map[string]xmlSpan
	values map[string]string
	// content holds the range of the content of every element the map keeps as
	// a container, keyed by the element's path. A value the fuzzer puts in
	// place of such an element is written over its content, so the element
	// keeps its tags, its prefixes and its place in the document.
	content map[string]xmlSpan
	// decls holds the namespace declarations taken out of the map, so a
	// document rebuilt from the map can keep them.
	decls map[string]string
}

// xmlSpan is the half-open byte range of a value in the source document. A
// span with start == end inserts text at that position.
type xmlSpan struct {
	start int
	end   int
	// quote is the delimiter of an attribute value, so a value written back
	// into it can be escaped for that delimiter. It is zero for text, and
	// xmlSelfClosing for the "/>" of an empty element.
	quote byte
}

// xmlSourceRecord is the form xmlSource takes in the map, so that a clone, a
// flatten and an unflatten of the map all carry it unchanged.
type xmlSourceRecord struct {
	Raw     string            `json:"raw"`
	Spans   map[string][2]int `json:"spans"`
	Values  map[string]string `json:"values"`
	Content map[string][2]int `json:"content,omitempty"`
	Decls   map[string]string `json:"decls,omitempty"`
	// Quotes holds the delimiter of every attribute, so a value written back
	// into one is escaped for the delimiter the document used.
	Quotes map[string]uint8 `json:"quotes,omitempty"`
}

func (s *xmlSource) record() (string, error) {
	rec := xmlSourceRecord{Raw: s.raw, Spans: make(map[string][2]int, len(s.spans)), Values: s.values, Decls: s.decls}
	if len(s.content) > 0 {
		rec.Content = make(map[string][2]int, len(s.content))
		for path, span := range s.content {
			rec.Content[path] = [2]int{span.start, span.end}
		}
	}
	for path, span := range s.spans {
		rec.Spans[path] = [2]int{span.start, span.end}
		if span.quote != 0 {
			if rec.Quotes == nil {
				rec.Quotes = make(map[string]uint8)
			}
			rec.Quotes[path] = span.quote
		}
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// XMLPathSeparator is the separator between the segments of a path into an XML
// document, the way the ranges of the source document are keyed.
const XMLPathSeparator = xmlPathSeparator

// XMLAttributeQuote returns the delimiter the document used for the attribute a
// span path names, so a value written back into that attribute can be escaped
// for the delimiter it sits between.
func XMLAttributeQuote(data KV, path string) (byte, bool) {
	source := loadXMLSource(data)
	if source == nil {
		return 0, false
	}
	span, ok := source.spans[path]
	if !ok || span.quote == 0 || span.quote == xmlSelfClosing {
		return 0, false
	}
	return span.quote, true
}

func loadXMLSource(data KV) *xmlSource {
	value, ok := data.Lookup(xmlSourceKey)
	if !ok {
		return nil
	}
	encoded, ok := value.(string)
	if !ok {
		return nil
	}
	var rec xmlSourceRecord
	if err := json.Unmarshal([]byte(encoded), &rec); err != nil {
		return nil
	}
	source := &xmlSource{raw: rec.Raw, spans: make(map[string]xmlSpan, len(rec.Spans)), values: rec.Values, decls: rec.Decls}
	for path, span := range rec.Spans {
		source.spans[path] = xmlSpan{start: span[0], end: span[1], quote: rec.Quotes[path]}
	}
	if len(rec.Content) > 0 {
		source.content = make(map[string]xmlSpan, len(rec.Content))
		for path, span := range rec.Content {
			source.content[path] = xmlSpan{start: span[0], end: span[1]}
		}
	}
	return source
}

// xmlNode is one element of the source document: the element's own name, its
// attributes with the ranges of their values, its text runs and its children in
// document order.
type xmlNode struct {
	local    string
	attrs    []xmlNodeAttr
	children []*xmlNode
	texts    []xmlSpan
	// contentEnd is the offset where the element's content ends, at its end tag.
	// contentStart is the offset just after the element's start tag, where text
	// goes when the element has none. selfClosing marks an element that has no
	// place to put text.
	contentStart int
	contentEnd   int
	selfClosing  bool
}

type xmlNodeAttr struct {
	local string
	span  xmlSpan
	// declaration marks xmlns and xmlns:* attributes, which declare namespaces
	// instead of holding a value the target can fuzz.
	declaration bool
}

// parseXMLTree reads the element structure of doc and the range of every value
// in it. A document it cannot read in full is reported, and the caller falls
// back to rebuilding the document from the map.
func parseXMLTree(doc string) (*xmlNode, bool) {
	decoder := xml.NewDecoder(strings.NewReader(doc))
	root := &xmlNode{}
	stack := []*xmlNode{root}
	for {
		before := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		after := int(decoder.InputOffset())
		top := stack[len(stack)-1]
		switch element := token.(type) {
		case xml.StartElement:
			node := &xmlNode{local: element.Name.Local, contentStart: after}
			node.attrs, node.selfClosing = parseXMLAttributes(doc[before:after], before)
			top.children = append(top.children, node)
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 1 {
				return nil, false
			}
			stack[len(stack)-1].contentEnd = before
			stack = stack[:len(stack)-1]
		case xml.CharData:
			top.texts = append(top.texts, xmlSpan{start: before, end: after})
		}
	}
	if len(stack) != 1 || len(root.children) != 1 {
		return nil, false
	}
	return root.children[0], true
}

// parseXMLAttributes returns the attributes of one start tag, with the range of
// each value in doc, given the tag's own text and where it starts in doc.
func parseXMLAttributes(tag string, offset int) ([]xmlNodeAttr, bool) {
	var attrs []xmlNodeAttr
	// skip "<name"
	i := 0
	for i < len(tag) && tag[i] != ' ' && tag[i] != '\t' && tag[i] != '\n' && tag[i] != '\r' && tag[i] != '/' && tag[i] != '>' {
		i++
	}
	for i < len(tag) {
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r') {
			i++
		}
		if i >= len(tag) {
			break
		}
		if tag[i] == '/' || tag[i] == '>' {
			return attrs, tag[i] == '/' && i+1 < len(tag) && tag[i+1] == '>'
		}
		nameStart := i
		for i < len(tag) && tag[i] != '=' && tag[i] != ' ' && tag[i] != '\t' && tag[i] != '\n' && tag[i] != '\r' {
			i++
		}
		name := tag[nameStart:i]
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r') {
			i++
		}
		if i >= len(tag) || tag[i] != '=' {
			return nil, false
		}
		i++
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r') {
			i++
		}
		if i >= len(tag) || (tag[i] != '"' && tag[i] != '\'') {
			return nil, false
		}
		quote := tag[i]
		i++
		valueStart := i
		for i < len(tag) && tag[i] != quote {
			i++
		}
		if i >= len(tag) {
			return nil, false
		}
		local := name
		declaration := name == "xmlns"
		if colon := strings.IndexByte(name, ':'); colon >= 0 {
			local = name[colon+1:]
			declaration = name[:colon] == "xmlns"
		}
		attrs = append(attrs, xmlNodeAttr{
			local:       local,
			span:        xmlSpan{start: offset + valueStart, end: offset + i, quote: quote},
			declaration: declaration,
		})
		i++
	}
	return attrs, false
}

func (n *xmlNode) child(local string) []*xmlNode {
	var children []*xmlNode
	for _, child := range n.children {
		if child.local == local {
			children = append(children, child)
		}
	}
	return children
}

// attribute returns the last attribute with local name, as mxj keeps the last
// one when qualified names share it.
func (n *xmlNode) attribute(local string) (xmlNodeAttr, bool) {
	var found xmlNodeAttr
	ok := false
	for _, attr := range n.attrs {
		if attr.local == local {
			found = attr
			ok = true
		}
	}
	return found, ok
}

// textSpan returns the range of the element's text when the element has exactly
// one run of it, and an empty range inside the element when it has none.
// A pretty-printed element puts a whitespace run before and after its value, so
// a run that holds nothing but whitespace is not counted: the value keeps its
// span, and the document is not rebuilt without its prefixes.
func (n *xmlNode) textSpan(doc string) (xmlSpan, bool) {
	runs := n.texts
	if len(runs) > 1 {
		valued := make([]xmlSpan, 0, len(runs))
		for _, run := range runs {
			if strings.TrimSpace(doc[run.start:run.end]) == "" {
				continue
			}
			valued = append(valued, run)
		}
		if len(valued) > 0 {
			runs = valued
		}
	}
	switch len(runs) {
	case 1:
		return runs[0], true
	case 0:
		if n.selfClosing {
			// the "/>" is what text replaces: it becomes ">text</name>"
			return xmlSpan{start: n.contentStart - 2, end: n.contentStart, quote: xmlSelfClosing}, true
		}
		return xmlSpan{start: n.contentStart, end: n.contentStart}, true
	}
	return xmlSpan{}, false
}

func appendXMLPath(path string, segments ...string) string {
	if path == "" {
		return strings.Join(segments, xmlPathSeparator)
	}
	return path + xmlPathSeparator + strings.Join(segments, xmlPathSeparator)
}

// collectXMLSpans walks the decoded map against the document's element tree and
// records the range of every value it finds, so Encode can write a changed
// value back where it came from. Namespace declarations are dropped from the
// map: they are not values the target can fuzz.
func collectXMLSpans(node *xmlNode, value interface{}, path string, source *xmlSource) interface{} {
	switch typed := value.(type) {
	case string:
		source.values[path] = typed
		if span, ok := node.textSpan(source.raw); ok {
			source.spans[path] = span
		}
		return value
	case map[string]interface{}:
		if node.contentEnd > node.contentStart {
			source.content[path] = xmlSpan{start: node.contentStart, end: node.contentEnd}
		}
		for key, child := range typed {
			switch {
			case key == "#text":
				leaf := appendXMLPath(path, key)
				source.values[leaf] = toStringValue(child)
				if span, ok := node.textSpan(source.raw); ok {
					source.spans[leaf] = span
				}
			case strings.HasPrefix(key, "-"):
				attr, ok := node.attribute(key[1:])
				if !ok {
					continue
				}
				if attr.declaration {
					if source.decls == nil {
						source.decls = make(map[string]string)
					}
					source.decls[appendXMLPath(path, key)] = toStringValue(child)
					delete(typed, key)
					continue
				}
				leaf := appendXMLPath(path, key)
				source.values[leaf] = toStringValue(child)
				source.spans[leaf] = attr.span
			default:
				typed[key] = collectXMLChildSpans(node, key, child, path, source)
			}
		}
		if len(typed) == 0 {
			// an element with nothing in it still has to be named by the map,
			// or the document cannot be written back. It is not a container: what
			// it holds is a comment, whitespace, or nothing at all. Recording a
			// content range for it would let an unchanged empty value be written
			// over that content, so fuzzing a sibling dropped the comment.
			delete(source.content, path)
			source.values[path] = ""
			if span, ok := node.textSpan(source.raw); ok {
				source.spans[path] = span
			}
			return ""
		}
		return typed
	}
	return value
}

func collectXMLChildSpans(node *xmlNode, key string, value interface{}, path string, source *xmlSource) interface{} {
	children := node.child(key)
	if len(children) == 0 {
		return value
	}
	if list, ok := value.([]interface{}); ok {
		for i, item := range list {
			if i >= len(children) {
				break
			}
			list[i] = collectXMLSpans(children[i], item, appendXMLPath(path, key, strconv.Itoa(i)), source)
		}
		return list
	}
	return collectXMLSpans(children[0], value, appendXMLPath(path, key), source)
}

func toStringValue(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case RawXML:
		return string(typed)
	case nil:
		return ""
	}
	return fmt.Sprint(value)
}

// collectXMLLeaves walks the map the fuzzer edited and returns the current
// value of every leaf, keyed by the path it had when it was decoded.
func collectXMLLeaves(value interface{}, path string, leaves map[string]interface{}) {
	switch typed := value.(type) {
	case map[string]interface{}:
		if len(typed) == 0 {
			leaves[path] = ""
			return
		}
		for key, child := range typed {
			collectXMLLeaves(child, appendXMLPath(path, key), leaves)
		}
	case []interface{}:
		for i, item := range typed {
			collectXMLLeaves(item, appendXMLPath(path, strconv.Itoa(i)), leaves)
		}
	default:
		leaves[path] = value
	}
}

// applyXMLSource writes the changed values of data back into the document they
// were decoded from. It reports false when the map no longer matches the
// document, for example because a value was added or an element was removed,
// and the caller rebuilds the document from the map instead.
func (s *xmlSource) apply(data KV) (string, bool) {
	if len(data.Map) == 0 {
		return "", false
	}
	leaves := make(map[string]interface{}, len(s.values))
	for key, value := range data.Map {
		if key == "#_xml_header" || key == xmlSourceKey {
			continue
		}
		collectXMLLeaves(value, key, leaves)
	}
	type splice struct {
		span xmlSpan
		text string
	}
	var splices []splice
	// a value the fuzzer put in place of an element's content is written over
	// that content: the children of the element are gone from the map with it,
	// and the element itself keeps its tags and its prefixes
	replacedContent := make(map[string]bool)
	for path, raw := range leaves {
		span, ok := s.content[path]
		if !ok {
			continue
		}
		replacedContent[path] = true
		text := escapeXMLForSpan(toStringValue(raw), span)
		if rawXML, isRaw := raw.(RawXML); isRaw {
			text = string(rawXML)
		}
		splices = append(splices, splice{span: span, text: s.fill(span, text)})
	}
	underReplacedContent := func(path string) bool {
		for candidate := range replacedContent {
			if path == candidate || strings.HasPrefix(path, candidate+xmlPathSeparator) {
				return true
			}
		}
		return false
	}
	// every value of the document has to still be there: the document's text
	// keeps an element the map no longer names, and Encode cannot remove it
	for path := range s.values {
		if _, ok := leaves[path]; ok {
			continue
		}
		if underReplacedContent(path) {
			continue
		}
		return "", false
	}
	for path, raw := range leaves {
		if _, ok := s.content[path]; ok {
			continue
		}
		if underReplacedContent(path) {
			// the element's content is written again as a whole
			continue
		}
		original, ok := s.values[path]
		if !ok {
			// a value the document does not have: an element cannot be added
			// to the text without rebuilding the document
			return "", false
		}
		// RawXML is already in the form the encoder writes, so it is written
		// in place even when it reads the same as the value it replaces: a
		// payload that escapes to the document's own text still has to land.
		if rawXML, isRaw := raw.(RawXML); isRaw {
			span, ok := s.spans[path]
			if !ok {
				return "", false
			}
			splices = append(splices, splice{span: span, text: s.fill(span, string(rawXML))})
			continue
		}
		value := toStringValue(raw)
		if original == value {
			// unchanged values are left as the document wrote them, so a value
			// without a single span for its text needs none
			continue
		}
		span, ok := s.spans[path]
		if !ok {
			return "", false
		}
		splices = append(splices, splice{span: span, text: s.fill(span, escapeXMLForSpan(value, span))})
	}
	if len(splices) == 0 {
		return s.raw, true
	}
	sort.Slice(splices, func(i, j int) bool {
		if splices[i].span.start != splices[j].span.start {
			return splices[i].span.start < splices[j].span.start
		}
		return splices[i].span.end < splices[j].span.end
	})
	var out strings.Builder
	out.Grow(len(s.raw))
	last := 0
	for _, item := range splices {
		out.WriteString(s.raw[last:item.span.start])
		out.WriteString(item.text)
		last = item.span.end
	}
	out.WriteString(s.raw[last:])
	return out.String(), true
}

// escapeXMLForSpan escapes a decoded value for the place its span covers, so a
// value written back into a single-quoted attribute cannot end it. A payload
// that carries markup is not escaped: it is written as it is, and escaping its
// delimiter would stop a breakout payload from breaking out.
func escapeXMLForSpan(value string, span xmlSpan) string {
	escaped := EscapeXML(value, span.quote != 0 && span.quote != xmlSelfClosing)
	if span.quote != '\'' {
		return escaped
	}
	return strings.ReplaceAll(escaped, "'", "&#39;")
}

// fill returns what is written over a span for a text that is already escaped.
// The "/>" of an empty element becomes the end of the start tag, the text and an
// end tag named like the start tag.
func (s *xmlSource) fill(span xmlSpan, text string) string {
	if span.quote != xmlSelfClosing {
		return text
	}
	tag := s.raw[strings.LastIndexByte(s.raw[:span.start], '<')+1 : span.start]
	if end := strings.IndexAny(tag, " \t\r\n"); end >= 0 {
		tag = tag[:end]
	}
	return ">" + text + "</" + tag + ">"
}

// restoreDeclarations puts the namespace declarations the decoder took out of
// the map back into a document rebuilt from it, so a rebuilt document keeps
// them the way it did before they stopped being fuzz points. The values come
// back decoded, so they are escaped the way the encoder writes an attribute.
func (s *xmlSource) restoreDeclarations(body map[string]interface{}) {
	for path, value := range s.decls {
		segments := strings.Split(path, xmlPathSeparator)
		if len(segments) < 2 {
			continue
		}
		element, ok := xmlElementAt(body, segments[:len(segments)-1])
		if !ok {
			// the fuzzer replaced the element with a plain value, which has
			// nowhere to carry the attribute: rebuild the value as the
			// element's text so the declaration is not dropped
			element, ok = xmlScalarOwner(body, segments[:len(segments)-1])
			if !ok {
				continue
			}
		}
		element[segments[len(segments)-1]] = EscapeXML(value, true)
	}
}

// xmlScalarOwner turns an element that the map holds as a plain value into a
// map with that value as its text, and returns it, so an attribute the
// document had on the element can be put back on it.
func xmlScalarOwner(body map[string]interface{}, segments []string) (map[string]interface{}, bool) {
	if len(segments) == 0 {
		return nil, false
	}
	parent, ok := xmlElementAt(body, segments[:len(segments)-1])
	if !ok {
		return xmlSliceItemOwner(body, segments)
	}
	name := segments[len(segments)-1]
	text, ok := parent[name].(string)
	if !ok {
		return nil, false
	}
	owner := map[string]interface{}{"#text": text}
	parent[name] = owner
	return owner, true
}

// xmlSliceItemOwner does the same for a repeated element, which the map holds
// as an item of a slice: the plain value at the item's index becomes a map.
func xmlSliceItemOwner(body map[string]interface{}, segments []string) (map[string]interface{}, bool) {
	if len(segments) < 2 {
		return nil, false
	}
	index, err := strconv.Atoi(segments[len(segments)-1])
	if err != nil {
		return nil, false
	}
	holder, ok := xmlElementAt(body, segments[:len(segments)-2])
	if !ok {
		return nil, false
	}
	items, ok := holder[segments[len(segments)-2]].([]interface{})
	if !ok || index < 0 || index >= len(items) {
		return nil, false
	}
	text, ok := items[index].(string)
	if !ok {
		return nil, false
	}
	owner := map[string]interface{}{"#text": text}
	items[index] = owner
	return owner, true
}

// xmlElementAt returns the map at a path of element names and slice indexes.
func xmlElementAt(body map[string]interface{}, segments []string) (map[string]interface{}, bool) {
	var current interface{} = body
	for _, segment := range segments {
		switch typed := current.(type) {
		case map[string]interface{}:
			current = typed[segment]
		case []interface{}:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(typed) {
				return nil, false
			}
			current = typed[index]
		default:
			return nil, false
		}
	}
	element, ok := current.(map[string]interface{})
	return element, ok
}
