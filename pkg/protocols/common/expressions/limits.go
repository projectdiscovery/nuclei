package expressions

import "fmt"

// A template's expression text reaches the expression planner, which walks a
// parenthesised expression one recursive call per nested pair. The Go runtime
// cannot recover a stack overflow, so a template that nests deep enough takes
// the whole scan down instead of failing its own expression: 150000 nested pairs
// kill the process with "fatal error: stack overflow" in the planner, and the
// scan is gone with no result and no error.
//
// The limits below are measured against what templates actually write. The
// shipped corpus (nuclei-templates, 14941 files, 32958 expressions) nests
// parentheses at most 16 deep, in http/cves/2024/CVE-2024-51978.yaml, and its
// longest expression is 27884 bytes. Both limits are eight times those, so every
// shipped expression keeps working while a template cannot hand the planner a
// shape it cannot walk.
const (
	// MaxNestingDepth bounds how deeply parentheses may nest in one expression.
	MaxNestingDepth = 128

	// MaxExpressionLen bounds the length of one expression a template writes. It
	// is the same megabyte the marker scan already refuses a candidate past,
	// applied at every parse site rather than only to markers: 37 times the
	// longest expression in the shipped corpus.
	MaxExpressionLen = maxExpressionLen
)

// CheckExpressionLimits reports whether source, an expression a template wrote,
// stays inside what the planner can parse: MaxExpressionLen bytes and
// MaxNestingDepth nested parentheses. The error names the limit it broke.
func CheckExpressionLimits(source string) error {
	if len(source) > MaxExpressionLen {
		return fmt.Errorf("expression is %d bytes long, over the limit of %d", len(source), MaxExpressionLen)
	}

	return CheckExpressionNesting(source)
}

// CheckExpressionNesting reports whether source nests parentheses deeper than
// MaxNestingDepth. It is the check for a source rendered from a template
// expression, where a value the scan supplied can make the text long without
// making it deep.
func CheckExpressionNesting(source string) error {
	if nestingDepth(source, MaxNestingDepth) > MaxNestingDepth {
		return fmt.Errorf("expression nests parentheses deeper than the limit of %d", MaxNestingDepth)
	}

	return nil
}

// nestingDepth returns the deepest parenthesis nesting in source, and stops
// counting once the depth passes limit, since every caller only asks whether the
// source is over it.
//
// A parenthesis inside a string literal is text rather than nesting, so the scan
// skips string literals, reading a quote the way the expression lexer does: the
// literal runs to the matching quote, and a backslash escapes the byte after it.
func nestingDepth(source string, limit int) int {
	var (
		depth, deepest int
		quote          byte
		escaped        bool
	)

	for i := 0; i < len(source); i++ {
		character := source[i]

		if quote != 0 {
			switch {
			case escaped:
				escaped = false
			case character == '\\':
				escaped = true
			case character == quote:
				quote = 0
			}
			continue
		}

		switch character {
		case '\'', '"':
			quote = character
		case '(':
			depth++
			if depth > deepest {
				deepest = depth
				if deepest > limit {
					return deepest
				}
			}
		case ')':
			if depth > 0 {
				depth--
			}
		}
	}

	return deepest
}
