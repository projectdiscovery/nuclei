package sarif

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/exportfile"
	"github.com/projectdiscovery/sarif"
)

const (
	maxDetailValueLength   = 400
	maxExtractedValues     = 5
	maxRuleReferences      = 8
	fallbackTemplateRuleID = "nuclei-template"
)

// maxInfoValueLength keeps filled info whole for every template in
// nuclei-templates (the longest field is under 3000 characters) while a
// placeholder such as {{body}} cannot pour a whole response into the report.
const maxInfoValueLength = 4096

// Exporter is an exporter for nuclei sarif output format.
type Exporter struct {
	sarif   *sarif.Report
	mutex   *sync.Mutex
	rulemap map[string]int // contains rule-id && ruleIndex
	rules   []sarif.ReportingDescriptor
	options *Options
}

// Options contains the configuration options for sarif exporter client
type Options struct {
	// File is the file to export found sarif result to
	File string `yaml:"file"`
	// OmitRaw excludes the curl command, which is a rendering of the raw
	// request, from the report
	OmitRaw bool `yaml:"omit-raw"`
}

// defaultFile is used when no file is configured.
const defaultFile = "nuclei-results.sarif"

// New creates a new sarif exporter integration client based on options.
func New(options *Options) (*Exporter, error) {
	// An empty block in the generated reporting config must not end in a failed
	// write after the scan: fall back to a default file, as the CSV and PDF
	// exporters do, and check it can be written now.
	opts := &Options{}
	if options != nil {
		*opts = *options
	}
	if opts.File == "" {
		opts.File = defaultFile
	}
	if err := exportfile.CheckWritable(opts.File); err != nil {
		return nil, err
	}
	options = opts
	report := sarif.NewReport()
	exporter := &Exporter{
		sarif:   report,
		mutex:   &sync.Mutex{},
		rules:   []sarif.ReportingDescriptor{},
		rulemap: map[string]int{},
		options: options,
	}
	return exporter, nil
}

// addToolDetails adds details of static analysis tool (i.e nuclei)
func (exporter *Exporter) addToolDetails() {
	driver := sarif.ToolComponent{
		Name:         "Nuclei",
		Organization: "ProjectDiscovery",
		Product:      "Nuclei",
		ShortDescription: &sarif.MultiformatMessageString{
			Text: "Fast and Customizable Vulnerability Scanner",
		},
		FullDescription: &sarif.MultiformatMessageString{
			Text: "Fast and customizable vulnerability scanner based on simple YAML based DSL",
		},
		FullName:        "Nuclei " + config.Version,
		SemanticVersion: config.Version,
		DownloadUri:     "https://github.com/projectdiscovery/nuclei/releases",
		InformationUri:  "https://github.com/projectdiscovery/nuclei/releases",
		Rules:           exporter.rules,
	}
	exporter.sarif.RegisterTool(driver)

	reportLocation := sarif.ArtifactLocation{
		Uri: fileURI(exporter.options.File),
		Description: &sarif.Message{
			Text: "Nuclei Sarif Report",
		},
	}

	invocation := sarif.Invocation{
		CommandLine:         os.Args[0],
		Arguments:           os.Args[1:],
		ResponseFiles:       []sarif.ArtifactLocation{reportLocation},
		ExecutionSuccessful: true,
	}
	exporter.sarif.RegisterToolInvocation(invocation)
}

// fileURI returns the file URI of a report path. Prefixing "file:///" to the
// path as given gives "file:////tmp/report.sarif" for an absolute path and
// points a relative path at the root of the file system.
func fileURI(file string) string {
	// Resolve the directory before anything cleans the path lexically: for
	// a path such as "link/../report.sarif" the file is written next to the
	// symlink target, not next to the symlink.
	dir, name := filepath.Split(file)
	switch {
	case filepath.IsAbs(dir):
	case filepath.VolumeName(dir) != "" || (dir != "" && os.IsPathSeparator(dir[0])):
		// a Windows drive-relative ("C:report") or drive-rooted ("\report")
		// path is not relative to the working directory
		if absolute, err := filepath.Abs(dir); err == nil {
			dir = absolute
		}
	default:
		// joined by hand: filepath.Join would clean "link/.." away
		if wd, err := os.Getwd(); err == nil {
			dir = wd + string(filepath.Separator) + dir
		}
	}
	if runtime.GOOS == "windows" {
		// Windows removes "link\.." lexically before it walks the path, so
		// clean first there to name the file Close writes
		dir = filepath.Clean(dir)
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		file = filepath.Join(resolved, name)
	}
	if absolute, err := filepath.Abs(file); err == nil {
		file = absolute
	}
	file = filepath.ToSlash(file)
	if !strings.HasPrefix(file, "/") {
		// a Windows path such as C:/report.sarif
		file = "/" + file
	}
	return (&url.URL{Scheme: "file", Path: file}).String()
}

// getSeverity in terms of sarif
func (exporter *Exporter) getSeverity(severity string) (sarif.Level, string) {
	switch severity {
	case "critical":
		return sarif.Error, "9.4"
	case "high":
		return sarif.Error, "8"
	case "medium":
		return sarif.Note, "5"
	case "low":
		return sarif.Note, "2"
	case "info":
		return sarif.None, "1"
	}

	return sarif.None, unratedSeverityScore
}

// unratedSeverityScore is the security-severity of a finding whose severity is
// unknown. GitHub reads a value above 9.0 as critical, so the old fallback of
// 9.5 reported an unrated finding as the most severe one.
const unratedSeverityScore = "0.0"

// clampCVSSScore keeps a template's cvss score inside the 0.0-10.0 range the
// security-severity property is defined over. Code scanning ignores a value it
// cannot read, so an out-of-range score silently cost the finding its rating.
func clampCVSSScore(score float64) float64 {
	if score > 10 {
		return 10
	}
	return score
}

// Export exports a passed result event to sarif structure
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	severity := event.Info.SeverityHolder.Severity.String()
	ruleID := normalizeValue(event.TemplateID)
	if ruleID == "" {
		ruleID = fallbackTemplateRuleID
	}
	ruleName := normalizeValue(event.Info.Name)
	if ruleName == "" {
		ruleName = ruleID
	}
	resultTarget := getResultTarget(event)
	resultHeader := fmt.Sprintf("%s (%s) found on %s", ruleName, ruleID, event.URL)
	resultLevel, vulnRating := exporter.getSeverity(severity)
	if classification := event.Info.Classification; classification != nil && classification.CVSSScore > 0 {
		vulnRating = fmt.Sprintf("%.1f", clampCVSSScore(classification.CVSSScore))
	}

	// Add rule once and keep stable rule indices. The descriptor carries the
	// template's description and help text, so it is built only for the first
	// result of a rule and reused for every later result of that template.
	ruleIndex, found := exporter.rulemap[ruleID]
	if !found {
		ruleIndex = len(exporter.rules)
		exporter.rulemap[ruleID] = ruleIndex
		exporter.rules = append(exporter.rules, buildRule(event, ruleID, ruleName, vulnRating))
	}

	location := buildLocation(event, resultTarget)

	// Work on a copy: every exporter is handed the same event. The curl
	// command is a rendering of the raw request, headers and cookies
	// included, so a report with omit-raw set must not carry it.
	messageEvent := event
	if exporter.options.OmitRaw {
		trimmed := *event
		trimmed.CURLCommand = ""
		trimmed.Request = ""
		trimmed.Response = ""
		messageEvent = &trimmed
	}

	// vulnerability report/result
	result := &sarif.Result{
		RuleId:    ruleID,
		RuleIndex: ruleIndex,
		Level:     resultLevel,
		Kind:      sarif.Open,
		Message:   buildResultMessage(messageEvent, resultHeader, ruleID),
		Locations: []sarif.Location{location},
		Rule: sarif.ReportingDescriptorReference{
			Id: ruleID,
		},
		Properties: buildResultProperties(event, resultTarget),
	}

	exporter.sarif.RegisterResult(*result)

	return nil

}

// Close Writes data and closes the exporter after operation
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if len(exporter.rules) == 0 {
		// no output if there are no results. The report path can still hold the
		// file of an earlier scan, and a stale file is read as this scan's
		// result, so it is removed rather than left in place. A symlinked path is
		// resolved first: removing the link would leave the stale report at its
		// target, and the next scan with findings would write a plain file in
		// place of the link instead of reaching that target again.
		// A device path such as /dev/stdout is left alone: following it can
		// reach the regular file stdout was redirected to, which is not a
		// stale report.
		stale := resolveReportDir(exporter.options.File)
		if isDevicePath(stale) {
			return nil
		}
		if resolved, err := filepath.EvalSymlinks(stale); err == nil {
			stale = resolved
		} else if info, lstatErr := os.Lstat(stale); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
			// A link whose target cannot be resolved, because the target is
			// gone or the directory holding it is unreadable, is the configured
			// report path. Removing the link would drop that configuration and
			// leave the next scan writing a plain file in its place.
			return nil
		}
		if info, err := os.Stat(stale); err == nil && !info.Mode().IsRegular() {
			// device paths such as /dev/null are not stale reports
			return nil
		}
		if err := os.Remove(stale); err != nil && !os.IsNotExist(err) {
			return errors.Wrap(err, "failed to clear the report of an earlier scan")
		}
		return nil
	}
	// links results and rules/templates
	exporter.addToolDetails()

	bin, err := exporter.sarif.ExportWithOptions(
		sarif.WithNormalization(true),
		sarif.WithEmptyObjectPruning(true),
	)
	if err != nil {
		return errors.Wrap(err, "failed to generate sarif report")
	}
	if err := os.WriteFile(exporter.options.File, bin, 0644); err != nil {
		return errors.Wrap(err, "failed to create sarif file")
	}

	return nil
}

// resolveReportDir resolves the directory components of path the way the
// filesystem does, so a '..' that follows a symlinked directory names the file
// the kernel would name rather than the one a lexical clean would. The final
// component is left alone: it is the report itself, and a symlink there has to
// stay visible to the device check.
func resolveReportDir(path string) string {
	dir, base := filepath.Split(path)
	if dir == "" {
		return path
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return path
	}
	return filepath.Join(resolvedDir, base)
}

// isDevicePath reports whether path names a device or a standard stream such
// as /dev/null or /dev/stdout, following symlinks so a link to one counts too.
func isDevicePath(path string) bool {
	for hops := 0; hops < 40; hops++ {
		clean := filepath.Clean(path)
		if strings.EqualFold(clean, os.DevNull) || clean == "/dev/stdin" ||
			clean == "/dev/stdout" || clean == "/dev/stderr" ||
			strings.HasPrefix(clean, "/dev/fd/") ||
			isProcFdPath(clean) {
			return true
		}
		info, err := os.Lstat(clean)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return false
		}
		target, err := os.Readlink(clean)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Dir(clean) + string(filepath.Separator) + target
		}
		// The directory parts are resolved the way the kernel resolves them,
		// whether the target is absolute or relative, so a '..' that follows a
		// symlinked directory names the file the kernel names. The final
		// component is left alone: a descriptor there has to stay visible.
		path = resolveReportDir(target)
	}
	// A chain this long is not a report path this check can classify, so the
	// path is preserved rather than cleaned.
	return true
}

// isProcFdPath reports whether path names a descriptor under /proc, either
// through the self link or through the process id the kernel resolves it to.
// Resolving /proc/self/fd gives /proc/<pid>/fd, and both name the same stream.
func isProcFdPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/proc/")
	if !ok {
		return false
	}
	// /proc/<owner>/task/<tid>/fd/<n> names the same stream as
	// /proc/<owner>/fd/<n>: a thread's descriptors are the process's.
	if owner, after, ok := strings.Cut(rest, "/task/"); ok {
		if !isProcOwner(owner) {
			return false
		}
		tid, tail, ok := strings.Cut(after, "/")
		if !ok || !strings.HasPrefix(tail, "fd/") {
			return false
		}
		_, err := strconv.Atoi(tid)
		return err == nil
	}
	owner, tail, ok := strings.Cut(rest, "/")
	if !ok || !strings.HasPrefix(tail, "fd/") {
		return false
	}
	return isProcOwner(owner)
}

// isProcOwner reports whether the /proc entry belongs to this process: the self
// and thread-self links, or a process id.
func isProcOwner(owner string) bool {
	if owner == "self" || owner == "thread-self" {
		return true
	}
	_, err := strconv.Atoi(owner)
	return err == nil
}

// asWritten returns the event with its info as the template wrote it. Every
// finding of a template shares one rule, so the rule describes the template;
// text filled for one finding goes on that finding's result message instead.
func asWritten(event *output.ResultEvent) *output.ResultEvent {
	if event.TemplateInfo == nil {
		return event
	}
	written := *event
	written.Info = *event.TemplateInfo
	return &written
}

func buildRule(event *output.ResultEvent, ruleID, ruleName, vulnRating string) sarif.ReportingDescriptor {
	// Extra metadata if generated sarif is uploaded to GitHub security page
	ghMeta := map[string]interface{}{
		"tags":              buildRuleTags(event),
		"security-severity": vulnRating,
	}

	// rule contain details of template
	templateEvent := asWritten(event)
	return sarif.ReportingDescriptor{
		Id:      ruleID,
		Name:    ruleName,
		HelpUri: normalizeValue(event.TemplateURL),
		ShortDescription: &sarif.MultiformatMessageString{
			Text: ruleName,
		},
		FullDescription: &sarif.MultiformatMessageString{
			Text: buildRuleDescription(templateEvent, ruleName),
		},
		Help: &sarif.MultiformatMessageString{
			Text:     buildRuleHelpText(templateEvent),
			Markdown: buildRuleHelpMarkdown(templateEvent, ruleName),
		},
		Properties: ghMeta,
	}
}

func buildRuleDescription(event *output.ResultEvent, ruleName string) string {
	description := normalizeValue(event.Info.Description)
	if description == "" {
		description = ruleName
	}
	if templateURL := normalizeValue(event.TemplateURL); templateURL != "" {
		description += "\nMore details at\n" + templateURL
	}
	return description
}

func buildRuleHelpText(event *output.ResultEvent) string {
	sections := []string{}

	if description := normalizeValue(event.Info.Description); description != "" {
		sections = append(sections, description)
	}
	if impact := normalizeValue(event.Info.Impact); impact != "" {
		sections = append(sections, "Impact: "+impact)
	}
	if remediation := normalizeValue(event.Info.Remediation); remediation != "" {
		sections = append(sections, "Remediation: "+remediation)
	}
	if templatePath := normalizeValue(firstNonEmpty(event.Template, event.TemplatePath)); templatePath != "" {
		sections = append(sections, "Nuclei Template: "+templatePath)
	}
	if refs := getReferences(event); len(refs) > 0 {
		sections = append(sections, "References: "+strings.Join(refs, ", "))
	}
	if templateURL := normalizeValue(event.TemplateURL); templateURL != "" {
		sections = append(sections, "More details: "+templateURL)
	}

	if len(sections) == 0 {
		return "No additional template metadata was provided by the scanner."
	}

	return strings.Join(sections, "\n")
}

func buildRuleHelpMarkdown(event *output.ResultEvent, ruleName string) string {
	lines := []string{fmt.Sprintf("### %s", ruleName), ""}

	if description := normalizeValue(event.Info.Description); description != "" {
		lines = append(lines, description, "")
	}
	if impact := normalizeValue(event.Info.Impact); impact != "" {
		lines = append(lines, fmt.Sprintf("- **Impact:** %s", impact))
	}
	if remediation := normalizeValue(event.Info.Remediation); remediation != "" {
		lines = append(lines, fmt.Sprintf("- **Remediation:** %s", remediation))
	}
	if templatePath := normalizeValue(firstNonEmpty(event.Template, event.TemplatePath)); templatePath != "" {
		lines = append(lines, fmt.Sprintf("- **Nuclei Template:** %s", templatePath))
	}

	if refs := getReferences(event); len(refs) > 0 {
		lines = append(lines, "", "**References**")
		for _, ref := range refs {
			lines = append(lines, "- "+ref)
		}
	}

	if templateURL := normalizeValue(event.TemplateURL); templateURL != "" {
		lines = append(lines, "", "More details: "+templateURL)
	}

	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func buildResultMessage(event *output.ResultEvent, resultHeader, ruleID string) *sarif.Message {
	detailLines := []string{}
	// Filled info is all the report has of this finding's text, so it gets a
	// longer limit than the other details.
	for _, field := range event.Info.FilledFields(event.TemplateInfo) {
		if value := normalizeAndTruncate(*field.Value, maxInfoValueLength); value != "" {
			detailLines = append(detailLines, field.Label+": "+value)
		}
	}
	target := getResultTarget(event)
	addDetail(&detailLines, "Target", target)
	if matched := normalizeAndTruncate(event.Matched, maxDetailValueLength); matched != "" && matched != target {
		addDetail(&detailLines, "Matched At", matched)
	}
	if baseURL := normalizeAndTruncate(event.URL, maxDetailValueLength); baseURL != "" {
		addDetail(&detailLines, "Base URL", baseURL)
	}
	if host := normalizeAndTruncate(event.Host, maxDetailValueLength); host != "" && host != target {
		addDetail(&detailLines, "Host", host)
	}
	addDetail(&detailLines, "IP", event.IP)
	addDetail(&detailLines, "Protocol", event.Type)
	addDetail(&detailLines, "Matcher", event.MatcherName)
	addDetail(&detailLines, "Extractor", event.ExtractorName)
	addDetail(&detailLines, "Nuclei Template", ruleID)
	if templatePath := normalizeAndTruncate(firstNonEmpty(event.Template, event.TemplatePath), maxDetailValueLength); templatePath != "" {
		addDetail(&detailLines, "Nuclei Template Path", templatePath)
	}
	if extracted := formatExtractedResults(event.ExtractedResults); extracted != "" {
		addDetail(&detailLines, "Extracted Results", extracted)
	}

	reproduction := normalizeAndTruncate(event.CURLCommand, maxDetailValueLength*2)

	text := resultHeader
	if len(detailLines) > 0 {
		text += "\n" + strings.Join(detailLines, "\n")
	}
	if reproduction != "" {
		text += "\nReproduce:\n"
		text += "```bash\n" + reproduction + "\n```"
	}

	markdownLines := []string{resultHeader}
	if len(detailLines) > 0 {
		markdownLines = append(markdownLines, "", "\n**Triage Details**:")
		for _, detail := range detailLines {
			parts := strings.SplitN(detail, ": ", 2)
			if len(parts) == 2 {
				markdownLines = append(markdownLines, fmt.Sprintf("- **%s:** %s", parts[0], parts[1]))
				continue
			}
			markdownLines = append(markdownLines, "- "+detail)
		}
	}
	if reproduction != "" {
		markdownLines = append(markdownLines, "", "\n**Reproduce**:", "```bash", reproduction, "```")
	}

	return &sarif.Message{
		Text:     text,
		Markdown: strings.Join(markdownLines, "\n"),
	}
}

func buildResultProperties(event *output.ResultEvent, target string) map[string]interface{} {
	properties := map[string]interface{}{}

	if normalizedTarget := normalizeAndTruncate(target, maxDetailValueLength); normalizedTarget != "" {
		properties["target"] = normalizedTarget
	}
	if matched := normalizeAndTruncate(event.Matched, maxDetailValueLength); matched != "" {
		properties["matched-at"] = matched
	}
	if matcher := normalizeAndTruncate(event.MatcherName, maxDetailValueLength); matcher != "" {
		properties["matcher"] = matcher
	}
	if extractor := normalizeAndTruncate(event.ExtractorName, maxDetailValueLength); extractor != "" {
		properties["extractor"] = extractor
	}
	if len(event.ExtractedResults) > 0 {
		trimmed := make([]string, 0, maxExtractedValues)
		for i, value := range event.ExtractedResults {
			if i >= maxExtractedValues {
				break
			}
			if normalized := normalizeAndTruncate(value, maxDetailValueLength); normalized != "" {
				trimmed = append(trimmed, normalized)
			}
		}
		if len(trimmed) > 0 {
			properties["extracted-results"] = trimmed
		}
	}
	if templatePath := normalizeAndTruncate(firstNonEmpty(event.Template, event.TemplatePath), maxDetailValueLength); templatePath != "" {
		properties["template-path"] = templatePath
	}

	if len(properties) == 0 {
		return nil
	}

	return properties
}

func buildLocation(event *output.ResultEvent, resultTarget string) sarif.Location {
	location := sarif.Location{
		Message: &sarif.Message{
			Text: resultTarget,
		},
		PhysicalLocation: sarif.PhysicalLocation{
			ArtifactLocation: sarif.ArtifactLocation{
				Uri: buildArtifactURI(event),
				Description: &sarif.Message{
					Text: resultTarget,
				},
			},
		},
	}

	if line := firstPositiveLine(event.Lines); line > 0 {
		location.PhysicalLocation.Region = &sarif.Region{StartLine: line}
	}

	return location
}

func buildArtifactURI(event *output.ResultEvent) string {
	if template := normalizePath(firstNonEmpty(event.Template, event.TemplatePath)); template != "" {
		if idx := strings.Index(template, "/nuclei-templates/"); idx >= 0 {
			return strings.TrimLeft(template[idx+len("/nuclei-templates/"):], "/")
		}
		return strings.TrimLeft(template, "/")
	}

	if targetPath := normalizePath(event.Path); targetPath != "" && targetPath != "/" && targetPath != "." {
		return strings.TrimLeft(targetPath, "/")
	}

	if templateID := normalizeValue(event.TemplateID); templateID != "" {
		return path.Join("nuclei-results", templateID+".txt")
	}

	return "nuclei-results/result.txt"
}

func buildRuleTags(event *output.ResultEvent) []string {
	tags := []string{"security"}
	for _, tag := range event.Info.Tags.ToSlice() {
		normalizedTag := normalizeValue(tag)
		if normalizedTag == "" {
			continue
		}
		tags = appendIfMissing(tags, normalizedTag)
	}

	if classification := event.Info.Classification; classification != nil {
		for _, cwe := range classification.CWEID.ToSlice() {
			if cweTag := buildCWETag(cwe); cweTag != "" {
				tags = appendIfMissing(tags, cweTag)
			}
		}
	}

	return tags
}

func getReferences(event *output.ResultEvent) []string {
	if event.Info.Reference == nil {
		return nil
	}
	references := event.Info.Reference.ToSlice()
	if len(references) == 0 {
		return nil
	}

	output := make([]string, 0, min(len(references), maxRuleReferences))
	for i, reference := range references {
		if i >= maxRuleReferences {
			break
		}
		if normalizedRef := normalizeAndTruncate(reference, maxDetailValueLength); normalizedRef != "" {
			output = append(output, normalizedRef)
		}
	}

	return output
}

func getResultTarget(event *output.ResultEvent) string {
	for _, value := range []string{event.Matched, event.URL, event.Host, event.Path} {
		if normalized := normalizeAndTruncate(value, maxDetailValueLength); normalized != "" {
			return normalized
		}
	}
	return "unknown target"
}

func formatExtractedResults(values []string) string {
	if len(values) == 0 {
		return ""
	}

	trimmed := make([]string, 0, maxExtractedValues)
	for i, value := range values {
		if i >= maxExtractedValues {
			break
		}
		if normalized := normalizeAndTruncate(value, maxDetailValueLength); normalized != "" {
			trimmed = append(trimmed, normalized)
		}
	}

	if len(trimmed) == 0 {
		return ""
	}

	if len(values) > len(trimmed) {
		trimmed = append(trimmed, fmt.Sprintf("... and %d more", len(values)-len(trimmed)))
	}

	return strings.Join(trimmed, ", ")
}

func firstPositiveLine(lines []int) int {
	for _, line := range lines {
		if line > 0 {
			return line
		}
	}
	return 0
}

func addDetail(lines *[]string, label, value string) {
	normalizedValue := normalizeAndTruncate(value, maxDetailValueLength)
	if normalizedValue == "" {
		return
	}
	*lines = append(*lines, fmt.Sprintf("%s: %s", label, normalizedValue))
}

func normalizeAndTruncate(value string, limit int) string {
	normalized := normalizeValue(value)
	if normalized == "" {
		return ""
	}
	if limit > 0 && len(normalized) > limit {
		// cut on a rune boundary: a split rune is written as U+FFFD
		cut := limit - 3
		for cut > 0 && !utf8.RuneStart(normalized[cut]) {
			cut--
		}
		return normalized[:cut] + "..."
	}
	return normalized
}

func normalizeValue(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	return strings.Join(strings.Fields(trimmed), " ")
}

func normalizePath(value string) string {
	normalized := strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if normalized == "" {
		return ""
	}
	return path.Clean(normalized)
}

func appendIfMissing(values []string, candidate string) []string {
	for _, existing := range values {
		if existing == candidate {
			return values
		}
	}
	return append(values, candidate)
}

func buildCWETag(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return ""
	}
	normalized = strings.TrimPrefix(normalized, "cwe-")
	digitsOnly := strings.Builder{}
	for _, char := range normalized {
		if char >= '0' && char <= '9' {
			digitsOnly.WriteRune(char)
		}
	}
	if digitsOnly.Len() == 0 {
		return ""
	}
	return "external/cwe/cwe-" + digitsOnly.String()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
