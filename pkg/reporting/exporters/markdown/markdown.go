package markdown

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/exportfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

const indexFileName = "index.md"
const extension = ".md"
const maxFilenameLength = 255

type Exporter struct {
	directory string
	options   *Options
	mutex     sync.Mutex
	index     *exportfile.Report
}

// Options contains the configuration options for GitHub issue tracker client
type Options struct {
	// Directory is the directory to export found results to
	Directory string `yaml:"directory"`
	OmitRaw   bool   `yaml:"omit-raw"`
	SortMode  string `yaml:"sort-mode"`
}

// New creates a new markdown exporter integration client based on options.
func New(options *Options) (*Exporter, error) {
	directory := options.Directory
	if options.Directory == "" {
		dir, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		directory = dir
	}
	// The reports hold raw requests and responses, so the directory is private
	// to its user. It is created here so a bad path fails before the scan runs;
	// the index is not touched, so a scan that never starts keeps the last
	// report where it is.
	if err := os.MkdirAll(directory, os.FileMode(0o700)); err != nil {
		return nil, err
	}

	return &Exporter{options: options, directory: directory}, nil
}

// openIndex writes the table header; the caller holds the mutex.
func (exporter *Exporter) openIndex() error {
	if exporter.index != nil {
		return nil
	}
	report, err := exportfile.OpenStream(filepath.Join(exporter.directory, indexFileName), nil)
	if err != nil {
		return err
	}
	// index generation header
	if _, err := report.Write([]byte(util.CreateTableHeader("Hostname/IP", "Finding", "Severity"))); err != nil {
		return err
	}
	exporter.index = report

	return nil
}

// Export exports a passed result event to markdown
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	filename := createFileName(event)

	// If the sort mode is set to severity, host, or template, then we need to get a safe version of the name for a
	// subdirectory to store the file in.
	// This will allow us to sort the files into subdirectories based on the sort mode. The subdirectory will need to
	// be created if it does not exist.
	subdirectory := ""
	switch exporter.options.SortMode {
	case "severity":
		subdirectory = event.Info.SeverityHolder.Severity.String()
	case "host":
		subdirectory = event.Host
	case "template":
		subdirectory = event.TemplateID
	}
	if subdirectory != "" {
		// Sanitize the subdirectory name to remove any characters that are not allowed in a directory name
		subdirectory = sanitizeFilename(subdirectory)

		// Create the subdirectory if it does not exist
		if err := fileutil.CreateFolders(filepath.Join(exporter.directory, subdirectory)); err != nil {
			return err
		}
	}

	host := util.CreateLink(escapeLinkText(event.Host), linkTarget(subdirectory, filename))
	finding := event.TemplateID + " " + event.MatcherName
	severity := event.Info.SeverityHolder.Severity.String()

	dataBuilder := &bytes.Buffer{}
	dataBuilder.WriteString(util.CreateHeading3(format.Summary(event)))
	dataBuilder.WriteString("\n")
	dataBuilder.WriteString(util.CreateHorizontalLine())
	dataBuilder.WriteString(format.CreateReportDescription(event, util.MarkdownFormatter{}, exporter.options.OmitRaw))

	// The index is opened before the finding is written: an export that cannot
	// be indexed must not leave a report behind that nothing points at, and the
	// row is added only once the report is there.
	if err := exporter.openIndex(); err != nil {
		return err
	}
	report, err := exportfile.OpenReplace(filepath.Join(exporter.directory, subdirectory, filename), nil)
	if err != nil {
		return err
	}
	if _, err := report.Write(dataBuilder.Bytes()); err != nil {
		return err
	}
	if err := report.Commit(); err != nil {
		return err
	}

	_, err = exporter.index.Write([]byte(util.CreateTableRow(util.EscapeTableCell(host), util.EscapeTableCell(finding), util.EscapeTableCell(severity))))

	return err
}

// linkTarget is the report path as a Markdown link destination: each segment
// is percent-encoded, and the parentheses too, so a name with a space, a '#',
// a '%' or an unbalanced ')' still points at the file.
func linkTarget(subdirectory, filename string) string {
	enc := func(seg string) string {
		seg = url.PathEscape(seg)
		seg = strings.ReplaceAll(seg, "(", "%28")
		return strings.ReplaceAll(seg, ")", "%29")
	}
	if subdirectory == "" {
		return enc(filename)
	}
	return enc(subdirectory) + "/" + enc(filename)
}

// escapeLinkText keeps a host that carries brackets from ending the link text.
func escapeLinkText(text string) string {
	text = strings.ReplaceAll(text, "[", "\\[")
	return strings.ReplaceAll(text, "]", "\\]")
}

func createFileName(event *output.ResultEvent) string {
	operatorName := ""
	if event.MatcherName != "" {
		operatorName = event.MatcherName
	} else if event.ExtractorName != "" {
		operatorName = event.ExtractorName
	}

	// Keep the UUID and extension outside the truncated prefix. Cutting the
	// assembled name drops them when the template id or host is long, so
	// different findings overwrite one report.
	uniqueSuffix := "-" + uuid.NewString()
	if operatorName != "" {
		operatorBudget := maxFilenameLength - len(uniqueSuffix) - len(extension) - 1
		uniqueSuffix += "-" + truncateFilename(sanitizeFilenamePart(operatorName), operatorBudget)
	}
	uniqueSuffix += extension

	prefix := sanitizeFilenamePart(event.TemplateID + "-" + event.Host)
	prefix = truncateFilename(prefix, maxFilenameLength-len(uniqueSuffix))
	return prefix + uniqueSuffix
}

// Close finishes the index. A scan that found nothing leaves an empty table
// rather than the report of the last scan.
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if err := exporter.openIndex(); err != nil {
		return err
	}

	return exporter.index.Commit()
}

func sanitizeFilename(filename string) string {
	return truncateFilename(sanitizeFilenamePart(filename), maxFilenameLength)
}

func sanitizeFilenamePart(filename string) string {
	// Note: "\\" must be replaced together with "/" so an attacker-controlled
	// host or template id with Windows-style path separators cannot traverse
	// out of the configured directory when this value is later used as a
	// subdirectory or filename. ".." is replaced for the same reason — even
	// without a separator, a name of "..foo" is harmless but a name of ".."
	// alone (or any sequence containing "..") is treated by filepath.Clean as
	// a parent reference once joined with the report directory.
	// control characters (a newline in a matcher name, say) would split the
	// index row and the link that points at this file
	filename = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, filename)
	return stringsutil.ReplaceAll(filename, "_", "?", "/", "\\", "..", ">", "|", ":", ";", "*", "<", "\"", "'", " ")
}

func truncateFilename(filename string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(filename) <= maxBytes {
		return filename
	}
	filename = filename[:maxBytes]
	for len(filename) > 0 && !utf8.ValidString(filename) {
		filename = filename[:len(filename)-1]
	}
	return filename
}
