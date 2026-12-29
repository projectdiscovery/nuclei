package util

import (
	"fmt"
	"strings"

	"github.com/projectdiscovery/utils/errkit"
)

func CreateLink(title string, url string) string {
	return fmt.Sprintf("[%s](%s)", title, url)
}

func MakeBold(text string) string {
	return "**" + text + "**"
}

// EscapeTableCell makes a value safe inside one Markdown table cell: a pipe
// would end the cell and a line break would end the row.
func EscapeTableCell(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.ReplaceAll(text, "\\|", "\x00")
	text = strings.ReplaceAll(text, "|", "\\|")
	text = strings.ReplaceAll(text, "\x00", "\\|")
	return strings.ReplaceAll(text, "\n", "<br>")
}

// CreateTable builds a Markdown table; every cell is escaped with EscapeTableCell.
func CreateTable(headers []string, rows [][]string) (string, error) {
	return CreateTableEscaped(headers, rows, EscapeTableCell)
}

// CreateTableEscaped builds the same table with the caller's cell escaping, for
// formatters that write another dialect over the Markdown layout.
func CreateTableEscaped(headers []string, rows [][]string, escape func(string) string) (string, error) {
	headerSize := len(headers)
	if headerSize == 0 {
		return "", errkit.New("No headers provided")
	}

	for _, row := range rows {
		if len(row) > headerSize {
			return "", errkit.New("Too many columns for the given headers")
		}
	}

	var builder strings.Builder
	// Pre-size the output buffer to avoid repeated reallocations on large tables.
	estimatedSize := (len(rows) + 2) * (headerSize*8 + 4)
	builder.Grow(estimatedSize)

	writeEscapedTableRow(&builder, headers, headerSize, escape)
	builder.WriteByte('|')
	for range headerSize {
		builder.WriteString(" --- |")
	}
	builder.WriteByte('\n')

	for _, row := range rows {
		writeEscapedTableRow(&builder, row, headerSize, escape)
	}

	return builder.String(), nil
}

func writeEscapedTableRow(builder *strings.Builder, cells []string, totalCols int, escape func(string) string) {
	builder.WriteString("| ")
	for i := range totalCols {
		if i > 0 {
			builder.WriteString(" | ")
		}
		if i < len(cells) {
			builder.WriteString(escape(cells[i]))
		}
	}
	builder.WriteString(" |\n")
}

func CreateTableHeader(headers ...string) string {
	headerSize := len(headers)
	if headers == nil || headerSize == 0 {
		return ""
	}

	return CreateTableRow(headers...) +
		"|" + strings.Repeat(" --- |", headerSize) + "\n"
}

func CreateTableRow(elements ...string) string {
	return fmt.Sprintf("| %s |\n", strings.Join(elements, " | "))
}

func CreateHeading3(text string) string {
	return "### " + text + "\n"
}

func CreateHorizontalLine() string {
	// for regular markdown 3 dashes are enough, but for Jira the minimum is 4
	return "----\n"
}
