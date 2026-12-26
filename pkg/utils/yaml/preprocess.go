package yaml

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/extensions"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// reImportsPattern matches the line of an include directive. The directive is
// anchored to the start of the line so that the same text inside a template
// value is left alone, and the rest of the line is read by includeDirectives, so
// a path with spaces in it and a comment after it are both understood.
var reImportsPattern = regexp.MustCompile(`(?m)^([ \t]*)#[ \t]*!include:(.*)$`)

// includeFileExtensions are the extensions an include directive may name.
// nuclei loads both .yaml and .yml templates, so both are valid include
// targets; a directive naming anything else is left untouched.
var includeFileExtensions = []string{extensions.YAML, extensions.YML}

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

// PreProcess all include directives. templatePath is the path of the template
// currently being processed and is used to resolve relative include paths and
// to validate them.
func PreProcess(data []byte, templatePath string) ([]byte, error) {
	return preProcess(data, templatePath, make(map[string]struct{}), 0)
}

// includeDirective is one include directive of a template: where its line starts
// and ends, the indentation the included content inherits, and the file it names.
type includeDirective struct {
	start, end int
	indent     []byte
	path       string
}

// includeDirectives returns the directives of data that name a template file. A
// directive naming anything else is not an include and keeps the meaning it has
// always had, which is the comment it was written as, so a template that
// mentions one in a comment still loads.
func includeDirectives(data []byte) []includeDirective {
	matches := reImportsPattern.FindAllSubmatchIndex(data, -1)
	directives := make([]includeDirective, 0, len(matches))
	for _, match := range matches {
		if len(match) < 6 || match[4] < 0 {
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

	// the name ends at its extension, so "data.yml.txt" names no template file
	// and a name that carries the extension of a template inside it is not cut
	// short of it.
	end := -1
	for _, extension := range includeFileExtensions {
		index := strings.LastIndex(line, extension)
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

// trailingCommentIndex returns the index of a comment written after the name of
// a directive: a '#' that follows a space or a tab. A '#' inside a name is part
// of the name, so a name with no space before it is left alone.
func trailingCommentIndex(line string) int {
	for index := 1; index < len(line); index++ {
		if line[index] == '#' && (line[index-1] == ' ' || line[index-1] == '\t') {
			return index
		}
	}
	return -1
}

func preProcess(data []byte, templatePath string, includeStack map[string]struct{}, depth int) ([]byte, error) {
	// find all include directives that name a template file
	directives := includeDirectives(data)

	if len(directives) > 0 && StrictSyntax {
		return data, errors.New("include directive preprocessing is disabled")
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

		includeFileContent, err := readIncludedFile(resolvedInclude, includeStack, depth)
		if err != nil {
			return nil, err
		}

		// every line of the included file starts where the directive started
		padBytes := append([]byte("\n"), indent...)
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

func readIncludedFile(includeFileName string, includeStack map[string]struct{}, depth int) ([]byte, error) {
	includePath := includePathKey(includeFileName)
	if _, ok := includeStack[includePath]; ok {
		return nil, fmt.Errorf("circular include directive detected: %s", includeFileName)
	}

	includeStack[includePath] = struct{}{}
	defer delete(includeStack, includePath)

	includeFileContent, err := os.ReadFile(includeFileName)
	if err != nil {
		return nil, err
	}

	// if it's yaml, tries to preprocess that too recursively
	if stringsutil.HasSuffixAny(includeFileName, includeFileExtensions...) {
		if depth >= maxIncludeDepth {
			return nil, fmt.Errorf("include directive exceeded maximum include depth of %d", maxIncludeDepth)
		}
		includeFileContent, err = preProcess(includeFileContent, includeFileName, includeStack, depth+1)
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
