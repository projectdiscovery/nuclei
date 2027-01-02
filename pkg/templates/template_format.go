package templates

import (
	"bytes"
	stdjson "encoding/json"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
)

// utf8BOM is stripped before a format decision so a byte-order mark cannot make
// a JSON template look like YAML.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// templateFormatForData returns the format used to decode template data that
// did not come from the strict file path. Decoding is format-specific: the JSON
// decoder builds the multi-protocol request queue from the JSON document's own
// key order and, in strict mode, rejects trailing data that the YAML decoder
// silently drops. A source path, when one is known, keeps the extension's
// decision; data without one (ParseTemplateFromReader, a preprocessor expanded
// from a reader) is detected from its content.
func templateFormatForData(data []byte, options *protocols.ExecutorOptions) config.TemplateFormat {
	if options != nil && options.TemplatePath != "" {
		if format := config.GetTemplateFormatFromExt(options.TemplatePath); format != config.Unknown {
			return format
		}
		// A .yml or extensionless path has no format of its own; fall through
		// to the content, the same rule the extension-less path uses.
	}

	return detectTemplateFormat(data)
}

// detectTemplateFormat decides how to decode template data from the bytes
// alone. A template is JSON when it opens with a JSON object; anything else
// stays YAML, the historical assumption for data-sourced templates. YAML flow
// mappings also open with '{', so the first value has to parse as JSON before
// the payload is claimed for the JSON decoder.
func detectTemplateFormat(data []byte) config.TemplateFormat {
	if startsAsJSONObject(data) {
		return config.JSON
	}

	return config.YAML
}

// startsAsJSONObject reports whether data opens with a JSON object. Only the
// first value is inspected: a payload that continues with a second document is
// still JSON, so the JSON decoder rejects the trailing document instead of the
// YAML decoder silently keeping the first one.
func startsAsJSONObject(data []byte) bool {
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(data, utf8BOM), " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}

	var first stdjson.RawMessage
	return stdjson.NewDecoder(bytes.NewReader(trimmed)).Decode(&first) == nil
}
