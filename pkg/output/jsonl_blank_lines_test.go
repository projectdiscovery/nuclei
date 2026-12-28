package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A JSONL file written through NewWriter must hold one record per line.
//
// `NewWriter` sets AddNewLinesOutputFile, so `writeResult` terminates a JSON
// record itself; `fileWriter` terminates every write as well. A sink that does
// both ends each record with two newlines, which puts a blank line between
// records - JSONL readers that skip empties cope, line-oriented tools that do
// not (awk, sed, `wc -l`, a `while read` loop) see twice as many lines as there
// are findings.
func TestNewWriterJsonlHasNoBlankLinesBetweenRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	sink, err := newFileOutputWriter(path, false)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(WithJson(true, false), WithWriter(sink))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Write(&ResultEvent{TemplateID: "t1", Host: "h"}); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := strings.TrimRight(string(raw), "\n")
	lines := strings.Split(content, "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines for 3 records, got %d: %q", len(lines), content)
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			t.Fatalf("line %d is blank: %q", i+1, content)
		}
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			t.Fatalf("line %d is not one JSON object: %q", i+1, line)
		}
	}
}

// A sink that does not terminate its own records still gets them separated:
// the writer must not stop terminating for every other kind of file.
func TestNewWriterJsonlTerminatesForAPlainFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(WithJson(true, false), WithWriter(f))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := w.Write(&ResultEvent{TemplateID: "t1", Host: "h"}); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines for 2 records, got %d: %q", len(lines), string(raw))
	}
}
