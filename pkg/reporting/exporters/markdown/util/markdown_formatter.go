package util

import (
	"fmt"
	"strings"
)

type MarkdownFormatter struct{}

func (markdownFormatter MarkdownFormatter) MakeBold(text string) string {
	return MakeBold(text)
}

func (markdownFormatter MarkdownFormatter) CreateCodeBlock(title string, content string, language string) string {
	content, fence := fenceContent(content)
	return fmt.Sprintf("\n%s\n%s%s\n%s\n%s\n", markdownFormatter.MakeBold(title), fence, language, content, fence)
}

func (markdownFormatter MarkdownFormatter) CreateTable(headers []string, rows [][]string) (string, error) {
	return CreateTable(headers, rows)
}

func (markdownFormatter MarkdownFormatter) CreateLink(title string, url string) string {
	return CreateLink(title, url)
}

func (markdownFormatter MarkdownFormatter) CreateHorizontalLine() string {
	return CreateHorizontalLine()
}

// maxBacktickRun is the longest run of backticks that a code block keeps.
// cmark-gfm stores the length of a fence in one byte, so a fence of more than
// 255 backticks is closed by a line of 255.
const maxBacktickRun = 254

// fenceContent returns the content of a code block and a fence that the content
// cannot close: one backtick longer than the longest run of backticks in it, and
// at least three.
//
// Backslash escapes do not work inside a code block, they would be shown as part
// of the content, so the content is kept as it is. Only a run of backticks that
// is too long for any fence is split with spaces.
func fenceContent(content string) (string, string) {
	longest := longestBacktickRun(content)
	if longest > maxBacktickRun {
		content = splitBacktickRuns(content)
		longest = maxBacktickRun
	}
	return content, strings.Repeat("`", max(3, longest+1))
}

// splitBacktickRuns puts a space after every maxBacktickRun backticks of a run
// that goes on. Shorter runs and the rest of the text stay as they are.
func splitBacktickRuns(text string) string {
	var builder strings.Builder
	run := 0
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] != '`':
			run = 0
		case run == maxBacktickRun:
			builder.WriteByte(' ')
			run = 1
		default:
			run++
		}
		builder.WriteByte(text[i])
	}
	return builder.String()
}

func longestBacktickRun(text string) int {
	longest, run := 0, 0
	for i := 0; i < len(text); i++ {
		if text[i] != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest
}
