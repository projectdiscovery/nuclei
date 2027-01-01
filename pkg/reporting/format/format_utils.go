package format

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	unitutils "github.com/projectdiscovery/utils/unit"
)

// Summary returns a formatted built one line summary of the event
func Summary(event *output.ResultEvent) string {
	return fmt.Sprintf("%s (%s) found on %s", types.ToString(event.Info.Name), GetMatchedTemplateName(event), event.Host)
}

// GetMatchedTemplateName returns the matched template name from a result event
// together with the found matcher and extractor name, if present
func GetMatchedTemplateName(event *output.ResultEvent) string {
	matchedTemplateName := event.TemplateID
	if event.MatcherName != "" {
		matchedTemplateName += ":" + event.MatcherName
	}

	if event.ExtractorName != "" {
		matchedTemplateName += ":" + event.ExtractorName
	}

	return matchedTemplateName
}

type reportMetadataEditorHook func(event *output.ResultEvent, formatter ResultFormatter) string

var (
	// ReportGenerationMetadataHooks are the hooks for adding metadata to the report
	ReportGenerationMetadataHooks []reportMetadataEditorHook
)

func CreateReportDescription(event *output.ResultEvent, formatter ResultFormatter, omitRaw bool) string {
	template := GetMatchedTemplateName(event)
	builder := &bytes.Buffer{}
	fmt.Fprintf(builder, "%s: %s matched at %s\n\n", formatter.MakeBold("Details"), formatter.MakeBold(template), event.Host)

	attributes := utils.NewEmptyInsertionOrderedStringMap(4)
	attributes.Set("Protocol", strings.ToUpper(event.Type))
	attributes.Set("Full URL", event.Matched)
	attributes.Set("Timestamp", event.Timestamp.Format("Mon Jan 2 15:04:05 -0700 MST 2006"))
	if event.Confidence != "" {
		attributes.Set("Confidence", formatConfidence(event))
	}
	attributes.ForEach(func(key string, data interface{}) {
		fmt.Fprintf(builder, "%s: %s\n\n", formatter.MakeBold(key), types.ToString(data))
	})

	if len(ReportGenerationMetadataHooks) > 0 {
		for _, hook := range ReportGenerationMetadataHooks {
			builder.WriteString(hook(event, formatter))
		}
	}

	builder.WriteString(formatter.MakeBold("Template Information"))
	builder.WriteString("\n\n")
	builder.WriteString(CreateTemplateInfoTable(&event.Info, formatter))

	if !omitRaw {
		if event.Request != "" {
			builder.WriteString(formatter.CreateCodeBlock("Request", types.ToHexOrString(event.Request), "http"))
		}
		if event.Response != "" {
			var responseString string
			// If the response is larger than 5 kb, truncate it before writing.
			maxKbSize := 5 * unitutils.Kilo
			if len(event.Response) > maxKbSize {
				// cut on a rune boundary so the report stays valid UTF-8
				cut := maxKbSize
				for cut > 0 && !utf8.RuneStart(event.Response[cut]) {
					cut--
				}
				responseString = event.Response[:cut]
				responseString += ".... Truncated ...."
			} else {
				responseString = event.Response
			}
			builder.WriteString(formatter.CreateCodeBlock("Response", responseString, "http"))
		}
	}

	if len(event.ExtractedResults) > 0 || len(event.Metadata) > 0 || event.AnalyzerDetails != "" {
		builder.WriteString("\n")
		builder.WriteString(formatter.MakeBold("Extra Information"))
		builder.WriteString("\n\n")

		if len(event.ExtractedResults) > 0 {
			builder.WriteString(formatter.MakeBold("Extracted results:"))
			builder.WriteString("\n\n")

			for _, v := range event.ExtractedResults {
				builder.WriteString("- ")
				// keep the continuation lines inside the list item
				builder.WriteString(strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", "\n"), "\n", "\n  "))
				builder.WriteString("\n")
			}
			builder.WriteString("\n")
		}
		if event.AnalyzerDetails != "" {
			builder.WriteString(formatter.MakeBold("Analyzer Details:"))
			builder.WriteString("\n\n")

			builder.WriteString(event.AnalyzerDetails)
			builder.WriteString("\n")
		}
		if len(event.Metadata) > 0 {
			// A list or a map is rendered the way the template info table
			// renders it, not as the Go value: the finding's metadata reaches
			// the same report and the same issue body as the template's. A blank
			// value is kept: the metadata holds the request's payload values, so
			// an empty one is the payload the finding was made with.
			builder.WriteString(formatter.MakeBold("Metadata:"))
			builder.WriteString("\n\n")
			for _, k := range sortedKeys(event.Metadata) {
				builder.WriteString("- ")
				builder.WriteString(k)
				builder.WriteString(": ")
				builder.WriteString(metadataValueText(event.Metadata[k]))
				builder.WriteString("\n")
			}
			builder.WriteString("\n")
		}
	}
	if event.Interaction != nil {
		fmt.Fprintf(builder, "%s\n%s", formatter.MakeBold("Interaction Data"), formatter.CreateHorizontalLine())
		builder.WriteString(event.Interaction.Protocol)
		if event.Interaction.QType != "" {
			_, _ = fmt.Fprintf(builder, " (%s)", event.Interaction.QType)
		}
		fmt.Fprintf(builder, " Interaction from %s at %s", event.Interaction.RemoteAddress, event.Interaction.UniqueID)

		if event.Interaction.RawRequest != "" {
			builder.WriteString(formatter.CreateCodeBlock("Interaction Request", event.Interaction.RawRequest, ""))
		}
		if event.Interaction.RawResponse != "" {
			builder.WriteString(formatter.CreateCodeBlock("Interaction Response", event.Interaction.RawResponse, ""))
		}
	}

	reference := event.Info.Reference
	if reference != nil && !reference.IsEmpty() {
		builder.WriteString("\nReferences: \n")

		referenceSlice := reference.ToSlice()
		for i, item := range referenceSlice {
			builder.WriteString("- ")
			builder.WriteString(item)
			if len(referenceSlice)-1 != i {
				builder.WriteString("\n")
			}
		}
	}
	builder.WriteString("\n")

	if event.CURLCommand != "" && !omitRaw {
		builder.WriteString(
			formatter.CreateCodeBlock("CURL command", types.ToHexOrString(event.CURLCommand), "sh"),
		)
	}

	builder.WriteString("\n" + formatter.CreateHorizontalLine() + "\n")
	_, _ = fmt.Fprintf(builder, "Generated by %s", formatter.CreateLink("Nuclei "+config.Version, "https://github.com/projectdiscovery/nuclei"))
	data := builder.String()
	return data
}

func CreateTemplateInfoTable(templateInfo *model.Info, formatter ResultFormatter) string {
	rows := [][]string{
		{"Name", templateInfo.Name},
		{"Authors", templateInfo.Authors.String()},
		{"Tags", templateInfo.Tags.String()},
		{"Severity", templateInfo.SeverityHolder.Severity.String()},
	}

	if !utils.IsBlank(templateInfo.Description) {
		rows = append(rows, []string{"Description", lineBreakToHTML(templateInfo.Description)})
	}

	if !utils.IsBlank(templateInfo.Remediation) {
		rows = append(rows, []string{"Remediation", lineBreakToHTML(templateInfo.Remediation)})
	}

	classification := templateInfo.Classification
	if classification != nil {
		if classification.CVSSMetrics != "" {
			rows = append(rows, []string{"CVSS-Metrics", generateCVSSMetricsFromClassification(classification)})
		}

		rows = append(rows, generateCVECWEIDLinksFromClassification(classification)...)
		// CVSSScore is zero both when the template gives no score and when it
		// gives 0.0, so zero is treated as unset rather than printed as a score.
		// The csv and sarif exporters read the score the same way.
		if classification.CVSSScore > 0 {
			rows = append(rows, []string{"CVSS-Score", strconv.FormatFloat(classification.CVSSScore, 'f', 2, 64)})
		}
	}

	for _, key := range sortedKeys(templateInfo.Metadata) {
		switch value := templateInfo.Metadata[key].(type) {
		case nil:
		case string:
			if !utils.IsBlank(value) {
				rows = append(rows, []string{key, value})
			}
		default:
			// numbers, booleans, lists and maps are metadata too
			if text := metadataValueText(value); !utils.IsBlank(text) {
				rows = append(rows, []string{key, text})
			}
		}
	}

	table, _ := formatter.CreateTable([]string{"Key", "Value"}, rows)

	return table
}

// metadataValueText renders a non-string metadata value for the info table:
// lists join their items with ", " (nested values rendered the same way, blank
// and nil items skipped), maps become compact JSON with sorted keys, and
// scalars use the usual string conversion. A Go "[a b]" never reaches the report.
func metadataValueText(value interface{}) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case []string:
		items := make([]string, 0, len(v))
		for _, item := range v {
			if !utils.IsBlank(item) {
				items = append(items, item)
			}
		}
		return strings.Join(items, ", ")
	case []interface{}:
		items := make([]string, 0, len(v))
		for _, item := range v {
			if text := metadataValueText(item); !utils.IsBlank(text) {
				items = append(items, text)
			}
		}
		return strings.Join(items, ", ")
	case map[string]interface{}, map[interface{}]interface{}:
		if encoded, err := json.Marshal(normalizeMetadataMap(v)); err == nil {
			return string(encoded)
		}
		return ""
	default:
		return types.ToString(value)
	}
}

// normalizeMetadataMap turns the map[interface{}]interface{} that YAML decoders
// can produce into a map JSON can encode.
func normalizeMetadataMap(value interface{}) interface{} {
	switch v := value.(type) {
	case map[interface{}]interface{}:
		type entry struct {
			sortKey string
			key     interface{}
			value   interface{}
		}
		entries := make([]entry, 0, len(v))
		out := make(map[string]interface{}, len(v))
		for key, item := range v {
			// each value is normalized exactly once, for either output form
			normalized := normalizeMetadataMap(item)
			out[fmt.Sprint(key)] = normalized
			entries = append(entries, entry{fmt.Sprintf("%T:%v", key, key), normalizeMetadataMap(key), normalized})
		}
		if len(out) == len(v) {
			return out
		}
		// Two keys print the same (1, 1.0 and "1"): an object would drop one at
		// random. Write [key, value] pairs ordered by key type and value instead.
		// Keys of one type that print alike, such as several NaN keys, tie on
		// the sort key, so the encoded pair breaks the tie and the order never
		// depends on map iteration.
		pairText := func(e entry) string {
			encoded, err := json.Marshal([]interface{}{e.key, e.value})
			if err != nil {
				return fmt.Sprint(e.key, e.value)
			}
			return string(encoded)
		}
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].sortKey != entries[j].sortKey {
				return entries[i].sortKey < entries[j].sortKey
			}
			return pairText(entries[i]) < pairText(entries[j])
		})
		pairs := make([]interface{}, len(entries))
		for i, e := range entries {
			pairs[i] = []interface{}{e.key, e.value}
		}
		return pairs
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, item := range v {
			out[key] = normalizeMetadataMap(item)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, item := range v {
			out[i] = normalizeMetadataMap(item)
		}
		return out
	case float64:
		return jsonSafeFloat(v)
	case float32:
		return jsonSafeFloat(float64(v))
	}
	return value
}

// jsonSafeFloat keeps NaN and infinities, which encoding/json rejects, as text
// so one such value cannot drop the whole metadata row.
func jsonSafeFloat(f float64) interface{} {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return f
}

func generateCVSSMetricsFromClassification(classification *model.Classification) string {
	var cvssLinkPrefix string
	if strings.Contains(classification.CVSSMetrics, "CVSS:3.0") {
		cvssLinkPrefix = "https://www.first.org/cvss/calculator/3.0#"
	} else if strings.Contains(classification.CVSSMetrics, "CVSS:3.1") {
		cvssLinkPrefix = "https://www.first.org/cvss/calculator/3.1#"
	}

	if cvssLinkPrefix == "" {
		return classification.CVSSMetrics
	} else {
		return util.CreateLink(classification.CVSSMetrics, cvssLinkPrefix+classification.CVSSMetrics)
	}
}

func generateCVECWEIDLinksFromClassification(classification *model.Classification) [][]string {
	cwes := classification.CWEID.ToSlice()

	cweIDs := make([]string, 0, len(cwes))
	for _, value := range cwes {
		parts := strings.Split(value, "-")
		if len(parts) != 2 {
			continue
		}
		cweIDs = append(cweIDs, util.CreateLink(strings.ToUpper(value), fmt.Sprintf("https://cwe.mitre.org/data/definitions/%s.html", parts[1])))
	}

	var rows [][]string

	if len(cweIDs) > 0 {
		rows = append(rows, []string{"CWE-ID", strings.Join(cweIDs, ",")})
	}

	cves := classification.CVEID.ToSlice()
	cveIDs := make([]string, 0, len(cves))
	for _, value := range cves {
		cveIDs = append(cveIDs, util.CreateLink(strings.ToUpper(value), fmt.Sprintf("https://cve.mitre.org/cgi-bin/cvename.cgi?name=%s", value)))
	}
	if len(cveIDs) > 0 {
		rows = append(rows, []string{"CVE-ID", strings.Join(cveIDs, ",")})
	}

	return rows
}

// sortedKeys returns the keys of m in a fixed order, so a report does not
// reshuffle its metadata from one run to the next.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func lineBreakToHTML(text string) string {
	return strings.ReplaceAll(text, "\n", "<br>")
}

// formatConfidence renders the detection-confidence tier and 0-100 score, e.g.
// "High (85)".
func formatConfidence(event *output.ResultEvent) string {
	tier := event.Confidence
	if tier != "" {
		tier = strings.ToUpper(tier[:1]) + tier[1:]
		return fmt.Sprintf("%s (%d)", tier, event.ConfidenceScore)
	}
	return ""
}
