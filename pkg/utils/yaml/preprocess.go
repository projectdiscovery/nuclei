package yaml

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/extensions"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
)

// reImportsPattern matches the line of an include directive. The directive is
// anchored to the start of the line so that the same text inside a template
// value is left alone, and the rest of the line is read by includeDirectives, so
// a path with spaces in it and a comment after it are both understood.
var reImportsPattern = regexp.MustCompile(`(?m)^(?:\x{FEFF})?([ \t]*)#[ \t]*!include:(.*)$`)

// reInlineImportsPattern matches a directive that shares its line with a YAML
// structure marker: a list dash or a mapping key, with the directive written as
// the comment after it. Such a directive names a template file but is not on a
// line of its own, so it cannot be expanded where it stands: expanding it would
// splice the included lines under the marker, and ignoring it would load a
// template with a null value where the include was asked for.
var reInlineImportsPattern = regexp.MustCompile(`(?m)^(?:\x{FEFF})?[ \t]*(?:-[ \t]+|[^#\n]*?:[ \t]+)#[ \t]*!include:(.*)$`)

// includeFileExtensions are the extensions an include directive may name.
// nuclei loads both .yaml and .yml templates, so both are valid include
// targets; a directive naming anything else is left untouched.
var includeFileExtensions = []string{extensions.YAML, extensions.YML}

// includeMarker is the text every include directive carries.
var includeMarker = []byte("!include:")

const maxIncludeDepth = 32

// StrictSyntax determines if pre-processing directives should be observed
var StrictSyntax bool

// AllowLocalFileAccess mirrors the -allow-local-file-access (-lfa) option for
// the preprocessing stage. When false (the default), include directives are
// confined to the nuclei-templates directory and the including template's own
// directory.
var AllowLocalFileAccess bool

// TemplateBaseDirProvider, when set, returns an additional directory under which
// include directives are permitted (in addition to the including template's own
// directory). It is wired up by the catalog/config package to avoid an import
// cycle between this low-level utility package and catalog/config.
var TemplateBaseDirProvider func() string

// HasIncludes reports whether data carries an include directive. A directive
// that names a file which is not there is reported as an error rather than left
// in place, so a caller that caches a parsed template has to know a directive is
// there rather than whether expansion changed anything.
func HasIncludes(data []byte) bool {
	// the same reader PreProcess expands with, so a directive that is not one to
	// PreProcess (inside a value, or naming a file that is not a template) is not
	// one here either
	return bytes.Contains(data, includeMarker) && len(includeDirectives(data)) > 0
}

// maxExpandedIncludeBytes bounds what one template can pull in through include
// directives. Each directive is expanded on its own and a file may include the
// next one twice, so a small tree multiplies into gigabytes while staying well
// inside the depth limit.
const maxExpandedIncludeBytes = 8 << 20

// maxIncludeExpansions bounds how many include directives one template may
// expand. A tree whose leaf is empty writes almost nothing, so the byte bound
// alone lets the directives multiply down to the depth limit.
const maxIncludeExpansions = 10000

// paddedSize is the size of content after every newline is replaced by the
// indentation of the directive that includes it. The multiplication is checked,
// so a large indentation cannot wrap into a small number.
func paddedSize(content, pad []byte) int {
	newlines := bytes.Count(content, []byte("\n"))
	// The padding is written in place of the newline it follows, so a line grows
	// by the indentation alone and not by the indentation plus the newline that
	// was already counted in the content.
	growth := len(pad) - 1
	if growth <= 0 || newlines == 0 {
		return len(content)
	}
	padded := newlines * growth
	if padded/newlines != growth || padded > math.MaxInt-len(content) {
		return math.MaxInt
	}
	return len(content) + padded
}

// PreProcess expands the include directives of a template, and returns the
// template as it is when it carries none. templatePath is the path of the
// template currently being processed and is used to resolve relative include
// paths and to validate them.
//
// A directive that names a template file which is not there is reported as an
// error, so the bytes this returns never carry a directive that named a
// template: a caller cannot end up with a template that is missing the payloads
// or matchers it asked for and nothing saying so.
func PreProcess(data []byte, templatePath string) ([]byte, error) {
	expansions := 0
	return preProcess(data, templatePath, make(map[string]struct{}), 0, &expansions)
}

// rejectInlineDirectives rejects a directive written after a list dash or a
// mapping key on the same line. The text there is a comment, not text inside a
// value, so a template that carries one asks for an include and cannot have it;
// saying so is better than loading a template that silently has a null value
// where the included content was meant to be.
func rejectInlineDirectives(data []byte) error {
	valueLines := blockScalarLines(data)
	quoted := quotedScalarBytes(data, valueLines)
	for _, match := range reInlineImportsPattern.FindAllSubmatchIndex(data, -1) {
		if len(match) < 4 || match[2] < 0 {
			continue
		}
		if match[2] < len(quoted) && quoted[match[2]] {
			// the text is part of a quoted value, not a directive
			continue
		}
		if _, ok := includePathFromDirective(data[match[2]:match[3]]); !ok {
			continue
		}
		line := 1 + bytes.Count(data[:match[0]], []byte("\n"))
		if valueLines[line] {
			// the text is the value of a block scalar, not a directive
			continue
		}
		return errkit.Newf("include directive on line %d must be on a line of its own, not after a list dash or a mapping key", line)
	}
	return nil
}

// blockScalarLines returns the line numbers whose text is the content of a block
// scalar value, such as the body of a "description: |" key. A directive written
// there is part of the value, so it is neither expanded nor rejected.
func blockScalarLines(data []byte) map[int]bool {
	lines := make(map[int]bool)
	blockIndent := 0
	inBlock := false
	for index, line := range bytes.Split(data, []byte("\n")) {
		indent := leadingIndent(line)
		trimmed := strings.TrimSpace(string(line))
		if inBlock {
			if trimmed == "" || indent > blockIndent {
				lines[index+1] = true
				continue
			}
			inBlock = false
		}
		if parent, ok := blockScalarParent(line); ok {
			inBlock = true
			blockIndent = parent
		}
	}
	return lines
}

// leadingIndent is the width of the spaces and tabs that start a line.
func leadingIndent(line []byte) int {
	indent := 0
	for _, b := range line {
		if b != ' ' && b != '\t' {
			break
		}
		indent++
	}
	return indent
}

// blockScalarParent reports whether the line opens a block scalar and, if it
// does, the column that owns it: the column of the mapping key, or of the last
// list dash when the item is the value itself, as in "- |". A line indented
// deeper than that column is the scalar's content, and a line at the column ends
// it. The column of the dash itself cannot own a "key: |" value: a sibling key of
// the same list item is indented to the key's column, not past the dash.
func blockScalarParent(line []byte) (int, bool) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return 0, false
	}
	if index := strings.Index(trimmed, " #"); index >= 0 {
		trimmed = strings.TrimSpace(trimmed[:index])
	}
	if trimmed == "" {
		return 0, false
	}
	// strip the chomping indicator and the indentation indicator, in either order
	for range 2 {
		last := trimmed[len(trimmed)-1]
		if last == '+' || last == '-' || (last >= '0' && last <= '9') {
			trimmed = trimmed[:len(trimmed)-1]
			if trimmed == "" {
				return 0, false
			}
			continue
		}
		break
	}
	if !strings.HasSuffix(trimmed, "|") && !strings.HasSuffix(trimmed, ">") {
		return 0, false
	}
	head := trimmed[:len(trimmed)-1]
	if !strings.Contains(head, ":") {
		// "- |" and "- - |": the value is the item itself, and the item's dash
		// owns it. Text after the dash that is not another dash would be a key.
		if column, ok := lastListDashColumn(line); ok {
			return column, true
		}
		return 0, false
	}
	// "key: |" and "- key: |": the key's column owns the value
	return firstKeyColumn(line), true
}

// firstKeyColumn is the column of the first character after any leading spaces
// and list dashes, which is where the mapping key starts.
func firstKeyColumn(line []byte) int {
	column := 0
	for column < len(line) {
		switch {
		case line[column] == ' ' || line[column] == '\t':
			column++
		case line[column] == '-' && isListItemDash(line, column):
			column++
		default:
			return column
		}
	}
	return column
}

// lastListDashColumn is the column of the last list dash that starts the line.
func lastListDashColumn(line []byte) (int, bool) {
	last, found := 0, false
	column := 0
	for column < len(line) {
		switch {
		case line[column] == ' ' || line[column] == '\t':
			column++
		case line[column] == '-' && isListItemDash(line, column):
			last, found = column, true
			column++
		default:
			return last, found
		}
	}
	return last, found
}

// isListItemDash reports whether the dash at column starts a list item: it is the
// last character of the line or is followed by a space or a tab.
func isListItemDash(line []byte, column int) bool {
	if column+1 >= len(line) {
		return true
	}
	return line[column+1] == ' ' || line[column+1] == '\t'
}

// includeDirective is one include directive of a template: where its line starts
// and ends, the indentation the included content inherits, and the file it names.
type includeDirective struct {
	start, end int
	indent     []byte
	path       string
}

// quotedScalarBytes marks the bytes that are inside a quoted scalar value, single
// or double quoted, including a quoted value that runs over several lines. A
// directive written there is part of a string and not a directive: expanding it
// would rewrite the value, and refusing it would stop a template that only
// mentions the directive from loading. A quote on a line of a block scalar or in
// a comment starts no value, so an unmatched quote there does not hide the
// directives that follow.
func quotedScalarBytes(data []byte, valueLines map[int]bool) []bool {
	inside := make([]bool, len(data))
	var quote byte
	openIndex := -1
	line := 1
	inComment := false
	flowDepth := 0
	for index := 0; index < len(data); index++ {
		char := data[index]
		if char == '\n' {
			line++
			inComment = false
		}
		if quote == 0 {
			if inComment {
				continue
			}
			if char == '#' && startsComment(data, index) {
				inComment = true
				continue
			}
			switch char {
			case '[', '{':
				flowDepth++
			case ']', '}':
				if flowDepth > 0 {
					flowDepth--
				}
			}
			if (char == '\'' || char == '"') && !valueLines[line] && opensQuotedScalar(data, index, flowDepth > 0) {
				quote = char
				openIndex = index
				inside[index] = true
			}
			continue
		}
		inside[index] = true
		if quote == '"' && char == '\\' && index+1 < len(data) {
			index++
			inside[index] = true
			if data[index] == '\n' {
				line++
			}
			continue
		}
		if char != quote {
			continue
		}
		if quote == '\'' && index+1 < len(data) && data[index+1] == '\'' {
			// a doubled quote is an escaped one, and the value continues
			index++
			inside[index] = true
			continue
		}
		quote = 0
		openIndex = -1
	}
	if quote != 0 && openIndex >= 0 {
		// a quote that never closes is text, not the start of a value: a plain
		// scalar can carry one, and reading the rest of the file as quoted would
		// leave every directive after it unexpanded without a word
		for index := openIndex; index < len(data); index++ {
			inside[index] = false
		}
	}
	return inside
}

// startsComment reports whether the '#' at index begins a comment: it is at the
// start of a line or follows a space or a tab.
func startsComment(data []byte, index int) bool {
	if index == 0 {
		return true
	}
	switch data[index-1] {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

// opensQuotedScalar reports whether the quote at index starts a value: it follows
// a mapping key, a list dash, a flow bracket or the start of a line. A quote
// anywhere else, such as the one in "don't" inside a comment, is text.
func opensQuotedScalar(data []byte, index int, inFlow bool) bool {
	previous := index - 1
	for previous >= 0 && (data[previous] == ' ' || data[previous] == '\t') {
		previous--
	}
	if previous < 0 {
		return true
	}
	if bytes.HasSuffix(data[:previous+1], []byte("!include:")) {
		// the quotes around an include name belong to the directive, which reads
		// them itself, and they do not open a value
		return false
	}
	switch data[previous] {
	case '-':
		// a dash in the middle of a plain scalar, as in "a - 'b", is text; only
		// a list dash at the start of the line opens a value
		return isListDashAt(data, previous)
	case ':':
		return true
	case '\n':
		// a value written on the line after its key or list dash opens here; a
		// quote on a continuation line of a plain scalar is text
		return previousLineOpensValue(data, previous)
	case '[', '{', ',':
		// a flow opener, or a separator inside one. A comma or a bracket in a
		// plain scalar is text, as in "SQLi, ' OR 1=1"
		return inFlow
	}
	return false
}

// previousLineOpensValue reports whether the line before the newline at newline
// ends with a mapping key or a list dash, which is where a value can start on
// the following line.
func previousLineOpensValue(data []byte, newline int) bool {
	previous := newline - 1
	for previous >= 0 && (data[previous] == ' ' || data[previous] == '\t' || data[previous] == '\r') {
		previous--
	}
	if previous < 0 {
		return true
	}
	switch data[previous] {
	case ':':
		return true
	case '-':
		return isListDashAt(data, previous)
	}
	return false
}

// isListDashAt reports whether the dash at dash starts a list item: it is
// followed by a space or tab, and only indentation and earlier list dashes come
// before it on the line.
func isListDashAt(data []byte, dash int) bool {
	if dash+1 >= len(data) || (data[dash+1] != ' ' && data[dash+1] != '\t') {
		return false
	}
	lineStart := bytes.LastIndexByte(data[:dash], '\n') + 1
	for index := lineStart; index < dash; index++ {
		switch data[index] {
		case ' ', '\t':
		case '-':
			if index+1 >= len(data) || (data[index+1] != ' ' && data[index+1] != '\t') {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// includeDirectives returns the directives of data that name a template file. A
// directive naming anything else is not an include and keeps the meaning it has
// always had, which is the comment it was written as, so a template that
// mentions one in a comment still loads.
func includeDirectives(data []byte) []includeDirective {
	matches := reImportsPattern.FindAllSubmatchIndex(data, -1)
	valueLines := blockScalarLines(data)
	quoted := quotedScalarBytes(data, valueLines)
	directives := make([]includeDirective, 0, len(matches))
	for _, match := range matches {
		if len(match) < 6 || match[4] < 0 {
			continue
		}
		if match[4] < len(quoted) && quoted[match[4]] {
			// the text is part of a quoted value, not a directive
			continue
		}
		if valueLines[1+bytes.Count(data[:match[0]], []byte("\n"))] {
			// the text is the value of a block scalar, not a directive
			continue
		}
		path, ok := includePathFromDirective(data[match[4]:match[5]])
		if !ok {
			continue
		}
		directives = append(directives, includeDirective{
			start:  match[0],
			end:    match[1],
			indent: data[match[2]:match[3]],
			path:   path,
		})
	}
	return directives
}

// hasTemplateExtension reports whether name ends with an extension the directive
// accepts, without regard to case.
func hasTemplateExtension(name string) bool {
	lower := strings.ToLower(name)
	for _, extension := range includeFileExtensions {
		if strings.HasSuffix(lower, extension) {
			return true
		}
	}
	return false
}

// includePathFromDirective returns the file a directive names. The name is
// everything up to its template extension, so a path with spaces in it stays
// whole and a comment written after the name is not part of it.
func includePathFromDirective(rest []byte) (string, bool) {
	// the space or tab after the colon separates the directive from the name, so
	// it is not part of the name; the spaces inside a path are. Only ASCII
	// spaces and tabs are taken off the front: a name that begins with another
	// kind of space begins with that character.
	line := strings.TrimLeft(strings.TrimRight(string(rest), " \t\r"), " \t")

	// a comment written after the name is not part of the name, and neither is
	// whatever it says: a comment that mentions a template file does not make
	// this directive an include of that file.
	if index := trailingCommentIndex(line); index >= 0 {
		line = strings.TrimRight(line[:index], " \t")
	}

	// A name written in quotes names the same file: the quotes are punctuation
	// around the name, not part of it. They are taken off only when they match,
	// so a path that carries one quote of its own is left as it is, and a line
	// that does not name a template file after that is still not a directive.
	if len(line) > 1 {
		if first, last := line[0], line[len(line)-1]; (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			if name, ok := templateNameEndingAt(line[1 : len(line)-1]); ok {
				return name, true
			}
		}
	}

	return templateNameEndingAt(line)
}

// trailingCommentIndex returns the index of a comment written after the name of
// a directive, or -1 when the line carries none.
//
// A '#' starts a comment when a space or a tab comes before it and either a
// space or a tab comes after it, or the text before it already names a template
// file. The last case is what a comment written without a space after the '#'
// looks like, and the first is what tells a comment from a name that carries a
// '#' of its own, such as "parts #1/child.yaml".
func trailingCommentIndex(line string) int {
	for index := 1; index < len(line); index++ {
		if line[index] != '#' {
			continue
		}
		if line[index-1] != ' ' && line[index-1] != '\t' {
			continue
		}
		if index+1 < len(line) && (line[index+1] == ' ' || line[index+1] == '\t') {
			return index
		}
		if _, ok := templateNameEndingAt(strings.TrimRight(line[:index], " \t")); ok {
			return index
		}
	}
	return -1
}

// asciiLower lowercases the ASCII letters in line and leaves every other byte
// alone, so an offset into the result is an offset into line.
func asciiLower(line string) string {
	lower := []byte(line)
	for index, char := range lower {
		if char >= 'A' && char <= 'Z' {
			lower[index] = char + ('a' - 'A')
		}
	}
	return string(lower)
}

// templateNameEndingAt returns the template file the text names, when a template
// extension ends it or is followed by a space or a tab. "data.yml.txt" names no
// template file, and a name that carries an extension inside it is not cut short
// of the extension that ends it.
func templateNameEndingAt(line string) (string, bool) {
	end := -1
	// The loader reads a template extension without regard to case, so an
	// include naming Child.YML has to expand the same way Child.yml does. The
	// comparison is done on an ASCII-only lowercase that keeps every byte in
	// place: strings.ToLower can change the length of a name ("Ⱥ" is two bytes
	// and lowercases to three), and an offset taken from it would index past the
	// end of the line.
	lower := asciiLower(line)
	for _, extension := range includeFileExtensions {
		index := strings.LastIndex(lower, extension)
		if index < 0 {
			continue
		}
		after := index + len(extension)
		if after != len(line) && line[after] != ' ' && line[after] != '\t' {
			continue
		}
		if after > end {
			end = after
		}
	}
	if end < 0 {
		return "", false
	}
	return line[:end], true
}

func preProcess(data []byte, templatePath string, includeStack map[string]struct{}, depth int, expansions *int) ([]byte, error) {
	// both directive patterns need this text, and most templates have none: skip
	// the line scans that would find nothing
	if !bytes.Contains(data, includeMarker) {
		return data, nil
	}

	// find all include directives that name a template file
	directives := includeDirectives(data)

	if len(directives) > 0 && StrictSyntax {
		return data, errors.New("include directive preprocessing is disabled")
	}

	if err := rejectInlineDirectives(data); err != nil {
		return nil, err
	}

	if len(directives) == 0 {
		return data, nil
	}

	// Expand each directive in place using its own offset. A strings.Replacer
	// cannot be used here because it collapses identical directive lines onto a
	// single replacement, which would reuse the first occurrence's indentation
	// for every later occurrence.
	var out bytes.Buffer
	lastEnd := 0
	// The expansion of this template is bounded by the bytes it writes. A nested
	// include is bounded by its own expansion, and its content is counted once
	// here, when it is spliced in: charging it at every level refused a template
	// that reaches a large wordlist through one intermediate file.
	written := 0

	for _, directive := range directives {
		matchStart, matchEnd := directive.start, directive.end

		// the indentation of the directive line is the padding the included
		// content inherits
		indent := directive.indent
		includeFileName := directive.path

		// resolve relative include paths against the including template's
		// directory rather than the process working directory.
		resolvedInclude := includeFileName
		if !filepath.IsAbs(resolvedInclude) && templatePath != "" {
			resolvedInclude = filepath.Join(filepath.Dir(templatePath), resolvedInclude)
		}

		// validate the include path unless local file access is enabled.
		if !AllowLocalFileAccess {
			if err := validateIncludePath(resolvedInclude, templatePath); err != nil {
				return nil, err
			}
		}

		// A directive that names a file nothing is at is reported rather than
		// dropped: the directive is a request for that file's content, and
		// leaving the line as a comment loads a template that is missing the
		// payloads or matchers it was written to include, with no sign of it.
		if !fileutil.FileExists(resolvedInclude) {
			return nil, errkit.Newf("include directive %q refers to %s, which does not exist", includeFileName, resolvedInclude)
		}

		if *expansions >= maxIncludeExpansions {
			return nil, fmt.Errorf("include directives expand more than %d times", maxIncludeExpansions)
		}
		*expansions++

		includeFileContent, err := readIncludedFile(resolvedInclude, includeStack, depth, expansions)
		if err != nil {
			return nil, err
		}

		// every line of the included file starts where the directive started
		padBytes := append([]byte("\n"), indent...)

		// The padded size is what the expansion costs: every newline of the
		// included content becomes the indentation of the directive, so a deep
		// indentation multiplies as well.
		size := paddedSize(includeFileContent, padBytes)
		if size > maxExpandedIncludeBytes-written {
			return nil, fmt.Errorf("include directives expand to more than %d bytes", maxExpandedIncludeBytes)
		}
		written += size

		// pad each line of file content with padBytes
		includeFileContent = bytes.ReplaceAll(includeFileContent, []byte("\n"), padBytes)

		// copy everything up to the directive line, then the expanded content at
		// the directive's own indentation, and resume after the directive.
		out.Write(data[lastEnd:matchStart])
		out.Write(indent)
		out.Write(includeFileContent)
		lastEnd = matchEnd
	}
	out.Write(data[lastEnd:])

	return out.Bytes(), nil
}

func readIncludedFile(includeFileName string, includeStack map[string]struct{}, depth int, expansions *int) ([]byte, error) {
	includePath := includePathKey(includeFileName)
	if _, ok := includeStack[includePath]; ok {
		return nil, fmt.Errorf("circular include directive detected: %s", includeFileName)
	}

	includeStack[includePath] = struct{}{}
	defer delete(includeStack, includePath)

	// the file is read up to the size one template may expand to, so an oversized
	// include is refused before it is loaded
	includeFile, err := os.Open(includeFileName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = includeFile.Close() }()
	includeFileContent, err := io.ReadAll(io.LimitReader(includeFile, maxExpandedIncludeBytes+1))
	if err != nil {
		return nil, err
	}
	if len(includeFileContent) > maxExpandedIncludeBytes {
		return nil, fmt.Errorf("included file %s is larger than %d bytes", includeFileName, maxExpandedIncludeBytes)
	}

	// if it's yaml, tries to preprocess that too recursively. The extension is
	// read without regard to case here too, or a Child.YML include would expand
	// its own content and leave the directives inside it unexpanded.
	if hasTemplateExtension(includeFileName) {
		if depth >= maxIncludeDepth {
			return nil, fmt.Errorf("include directive exceeded maximum include depth of %d", maxIncludeDepth)
		}
		includeFileContent, err = preProcess(includeFileContent, includeFileName, includeStack, depth+1, expansions)
		if err != nil {
			return nil, err
		}
	}

	return includeFileContent, nil
}

func includePathKey(includeFileName string) string {
	includePath, err := filepath.Abs(includeFileName)
	if err != nil {
		return filepath.Clean(includeFileName)
	}
	if evaluatedPath, err := filepath.EvalSymlinks(includePath); err == nil {
		return evaluatedPath
	}
	return includePath
}

// validateIncludePath checks that an include path resolves within the
// nuclei-templates directory or the including template's directory, and is not
// a hard-linked regular file.
func validateIncludePath(includePath, templatePath string) error {
	var allowedDirs []string
	if TemplateBaseDirProvider != nil {
		if baseDir := TemplateBaseDirProvider(); baseDir != "" {
			allowedDirs = append(allowedDirs, baseDir)
		}
	}
	if templatePath != "" {
		allowedDirs = append(allowedDirs, filepath.Dir(templatePath))
	}
	if !filepathutil.IsPathWithinAnyDirectory(includePath, allowedDirs...) {
		return errkit.Newf("include path %v is outside the templates directory and -lfa is not enabled", includePath)
	}
	if filepathutil.IsHardLinkedRegularFile(includePath) {
		return errkit.Newf("include path %v denied (hard link)", includePath)
	}
	return nil
}
