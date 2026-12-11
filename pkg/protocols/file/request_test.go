package file

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

func zipFile(t *testing.T, fileName string, data []byte) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	w1, err := w.Create(fileName)
	require.NoError(t, err)
	_, err = w1.Write(data)
	require.NoError(t, err)
	err = w.Close()
	require.NoError(t, err)
	return b.Bytes()
}

func gzipFile(t *testing.T, data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, err := w.Write(data)
	require.NoError(t, err)
	err = w.Close()
	require.NoError(t, err)
	return b.Bytes()
}

func TestFileExecuteWithResults(t *testing.T) {
	var testCaseBase = []byte("TEST\r\n1.1.1.1\r\n")
	const testCaseBaseFilename = "config.yaml"
	var testCases = []struct {
		fileName string
		data     []byte
	}{
		{
			fileName: testCaseBaseFilename,
			data:     testCaseBase,
		},
		{
			fileName: testCaseBaseFilename + ".gz",
			data:     gzipFile(t, testCaseBase),
		},
		{
			fileName: "config.yaml.zip",
			data:     zipFile(t, testCaseBaseFilename, testCaseBase),
		},
	}

	for _, tt := range testCases {
		options := testutils.DefaultOptions

		testutils.Init(options)
		templateID := "testing-file"
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   templateID,
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})

		request := &Request{
			ID:          templateID,
			MaxSize:     "1Gb",
			NoRecursive: false,
			Extensions:  []string{"all"},
			DenyList:    []string{".go"},
			Archive:     true,
			Operators: operators.Operators{
				Matchers: []*matchers.Matcher{{
					Name:  "test",
					Part:  "raw",
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Words: []string{"1.1.1.1"},
				}},
				Extractors: []*extractors.Extractor{{
					Part:  "raw",
					Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
					Regex: []string{"[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+"},
				}},
			},
			options: executerOpts,
		}
		err := request.Compile(executerOpts)
		require.Nil(t, err, "could not compile file request")

		tempDir, err := os.MkdirTemp("", "test-*")
		require.Nil(t, err, "could not create temporary directory")
		defer func() {
			_ = os.RemoveAll(tempDir)
		}()

		files := map[string][]byte{
			tt.fileName: tt.data,
		}
		for k, v := range files {
			err = os.WriteFile(filepath.Join(tempDir, k), v, permissionutil.TempFilePermission)
			require.Nil(t, err, "could not write temporary file")
		}

		var finalEvent *output.InternalWrappedEvent
		t.Run("valid", func(t *testing.T) {
			metadata := make(output.InternalEvent)
			previous := make(output.InternalEvent)
			ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
			err := request.ExecuteWithResults(ctxArgs, metadata, previous, func(event *output.InternalWrappedEvent) {
				finalEvent = event
			})
			require.Nil(t, err, "could not execute file request")
		})
		require.NotNil(t, finalEvent, "could not get event output from request")
		require.Equal(t, 1, len(finalEvent.Results), "could not get correct number of results")
		require.Equal(t, "test", finalEvent.Results[0].MatcherName, "could not get correct matcher name of results")
		require.Equal(t, 1, len(finalEvent.Results[0].ExtractedResults), "could not get correct number of extracted results")
		require.Equal(t, "1.1.1.1", finalEvent.Results[0].ExtractedResults[0], "could not get correct extracted results")
		finalEvent = nil
	}
}

// max-size: no is documented to process the whole file. It used to fail to
// compile, and -1 passed to io.LimitReader would have read nothing.
func TestFileExecuteWithMaxSizeNo(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-max-size-no"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	request := &Request{
		ID:         templateID,
		MaxSize:    "no",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"secret_key"},
			}},
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "config.txt"), []byte("secret_key=x\n"), permissionutil.TempFilePermission))

	var finalEvent *output.InternalWrappedEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
	err := request.ExecuteWithResults(ctxArgs, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
		finalEvent = event
	})
	require.NoError(t, err)
	require.NotNil(t, finalEvent, "max-size: no must still match the file content")
	require.Len(t, finalEvent.Results, 1)
}

func TestFileProtocolConcurrentExecution(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "nuclei-test-*")
	require.NoError(t, err)

	defer func() {
		_ = os.RemoveAll(tempDir)
	}()

	numFiles := 5
	for i := range numFiles {
		content := "TEST_CONTENT_MATCH_DATA"
		filePath := filepath.Join(tempDir, "test_"+string(rune('0'+i))+".txt")
		err := os.WriteFile(filePath, []byte(content), permissionutil.TempFilePermission)
		require.NoError(t, err)
	}

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-concurrent"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	var timesMutex sync.Mutex
	var processedFiles int64

	request := &Request{
		ID:          templateID,
		MaxSize:     "1Gb",
		NoRecursive: false,
		Extensions:  []string{"txt"},
		Archive:     false,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"TEST_CONTENT_MATCH_DATA"},
			}},
		},
		options: executerOpts,
	}

	err = request.Compile(executerOpts)
	require.NoError(t, err)

	input := contextargs.NewWithInput(context.Background(), tempDir)
	var results []*output.InternalWrappedEvent
	var resultMutex sync.Mutex

	startTime := time.Now()
	err = request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
		atomic.AddInt64(&processedFiles, 1)
		resultMutex.Lock()
		results = append(results, event)
		resultMutex.Unlock()

		// small delay to make timing differences more observable
		time.Sleep(10 * time.Millisecond)
	})
	totalTime := time.Since(startTime)
	require.NoError(t, err)

	finalProcessedFiles := atomic.LoadInt64(&processedFiles)
	t.Logf("Total execution time: %v", totalTime)
	t.Logf("Files processed: %d", finalProcessedFiles)
	t.Logf("Results returned: %d", len(results))

	// test 1: all files should be processed
	require.Equal(t, int64(numFiles), finalProcessedFiles, "Not all files were processed")

	// test 2: verify callback invocation timing shows concurrency
	timesMutex.Lock()
	defer timesMutex.Unlock()
}

// With -bs below 1 the file pool must still be built, so the request runs one
// file at a time.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFileExecuteWithResultsBulkSizeBelowOne(t *testing.T) {
	for _, bulkSize := range []int{0, -1} {
		t.Run(strconv.Itoa(bulkSize), func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.BulkSize = bulkSize
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "testing-file",
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			request := &Request{
				ID:         "testing-file",
				MaxSize:    "1Gb",
				Extensions: []string{"all"},
				Matchers: []*matchers.Matcher{{
					Name:  "test",
					Part:  "raw",
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Words: []string{"1.1.1.1"},
				}},
				options: executerOpts,
			}
			require.NoError(t, request.Compile(executerOpts))

			tempDir := t.TempDir()
			content := []byte("TEST\r\n1.1.1.1\r\n")
			require.NoError(t, os.WriteFile(filepath.Join(tempDir, "config.yaml"), content, permissionutil.TempFilePermission))

			var matched int

			input := contextargs.NewWithInput(t.Context(), tempDir)
			err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
				matched += len(event.Results)
			})
			require.NoError(t, err)
			require.Equal(t, 1, matched)
		})
	}
}

// A line longer than the line cap must not silently end the scan: the rest of
// the file still has to be matched. The cap is lowered so the test stays small.
func TestFileExecuteWithLongLine(t *testing.T) {
	old := maxLineSize
	maxLineSize = 1024
	t.Cleanup(func() { maxLineSize = old })

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-long-line"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"needle"},
			}},
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	data := strings.Repeat("a", int(maxLineSize)*3+1) + "\nneedle\n"
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "big.txt"), []byte(data), permissionutil.TempFilePermission))

	var matched int
	input := contextargs.NewWithInput(t.Context(), filepath.Join(tempDir, "big.txt"))
	err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		matched += len(event.Results)
	})
	require.NoError(t, err)
	require.Equal(t, 1, matched, "match after a line longer than the scanner buffer was never reported")
}

// A file that exactly fills the AND-condition chunk buffer must still be
// matched: it used to be mistaken for a token too long, silently ending the
// scan with no matches and no error.
func TestFileExecuteWithAndConditionExactChunk(t *testing.T) {
	old := defaultMaxReadSize
	defaultMaxReadSize = 1024
	t.Cleanup(func() { defaultMaxReadSize = old })

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-and-chunk"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"needle"},
			}},
			MatchersCondition: "and",
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	// exactly one full chunk followed by more content
	data := strings.Repeat("a", int(defaultMaxReadSize)) + "needle"
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "chunk.txt"), []byte(data), permissionutil.TempFilePermission))

	var matched int
	input := contextargs.NewWithInput(t.Context(), filepath.Join(tempDir, "chunk.txt"))
	err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		matched += len(event.Results)
	})
	require.NoError(t, err)
	require.Equal(t, 1, matched, "file that exactly fills the AND chunk buffer was silently never matched")
}

// After an exact-size AND chunk, the scanner's final EOF call carries no
// data. Emitting that empty token would match empty content, which a
// negative matcher that failed on the real content treats as a finding.
func TestFileExecuteWithAndConditionExactChunkNoEmptyTail(t *testing.T) {
	old := defaultMaxReadSize
	defaultMaxReadSize = 1024
	t.Cleanup(func() { defaultMaxReadSize = old })

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-and-empty-tail"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:     "test",
				Part:     "raw",
				Type:     matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words:    []string{"needle"},
				Negative: true,
			}},
			MatchersCondition: "and",
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	// exactly one full chunk, containing the word the negative matcher rejects
	data := "needle" + strings.Repeat("a", int(defaultMaxReadSize)-len("needle"))
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "chunk.txt"), []byte(data), permissionutil.TempFilePermission))

	var matched int
	input := contextargs.NewWithInput(t.Context(), filepath.Join(tempDir, "chunk.txt"))
	err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		matched += len(event.Results)
	})
	require.NoError(t, err)
	require.Equal(t, 0, matched, "empty tail chunk after an exact-size chunk produced a false match")
}

// Line mode must not allocate the 100Mb chunk buffer for a small file:
// ReadString accumulates long lines regardless of the reader's buffer size.
func TestFileLineModeSmallFileDoesNotAllocateChunkBuffer(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-line-alloc"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"needle"},
			}},
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "small.txt"), []byte("needle\n"), permissionutil.TempFilePermission))

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var matched int
	input := contextargs.NewWithInput(t.Context(), filepath.Join(tempDir, "small.txt"))
	err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		matched += len(event.Results)
	})
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Equal(t, 1, matched)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(chunkSize)/2,
		"scanning a small file allocated nearly the whole chunk buffer")
}

// The memory held for one line is bounded: a longer line comes out in chunks
// of at most the cap, and the lines around it are unchanged.
type readLineResult struct {
	line string
	more bool
}

func readAllLines(t *testing.T, input string, max int) []readLineResult {
	t.Helper()
	reader := newLineReader(strings.NewReader(input), max)
	var got []readLineResult
	for {
		line, more, err := reader.readLine()
		if err != nil {
			require.ErrorIs(t, err, io.EOF)
			return got
		}
		require.LessOrEqual(t, len(line), max)
		got = append(got, readLineResult{line, more})
	}
}

func TestLineReaderBoundsLineLength(t *testing.T) {
	input := strings.Repeat("a", 20) + "\nb\n\nc\r\nd" + strings.Repeat("e", 8) + "\nlast"
	require.Equal(t, []readLineResult{
		{"aaaaaaaa", true}, {"aaaaaaaa", true}, {"aaaa", false}, // 20 bytes, split at the cap
		{"b", false}, {"", false}, {"c", false}, // blank line kept, \r trimmed
		{"deeeeeee", true}, // 8 bytes plus its newline does not add an empty line
		{"e", false},
		{"last", false},
	}, readAllLines(t, input, 8))
}

func TestLineReaderTerminatorAfterExactCap(t *testing.T) {
	// a chunk that exactly fills the cap owns its CRLF, \n or final \r
	for name, input := range map[string]string{
		"crlf":      "aaaaaaaa\r\nnext",
		"lf":        "aaaaaaaa\nnext",
		"cr at eof": "aaaaaaaa\r",
	} {
		got := readAllLines(t, input, 8)
		require.Equal(t, readLineResult{"aaaaaaaa", false}, got[0], name)
		if name == "cr at eof" {
			require.Len(t, got, 1, name)
		} else {
			require.Equal(t, []readLineResult{{"aaaaaaaa", false}, {"next", false}}, got, name)
		}
	}
}

func TestLineReaderTrimsCRSplitByCap(t *testing.T) {
	// the cap falls between the last byte and the \r of a CRLF line end, or
	// right before a final \r: the \r is a terminator, not line content
	require.Equal(t, []readLineResult{{"aaaaaaa", false}, {"next", false}}, readAllLines(t, "aaaaaaa\r\nnext", 8))
	require.Equal(t, []readLineResult{{"aaaaaaa", false}, {"next", false}}, readAllLines(t, "aaaaaaa\nnext", 8))
	require.Equal(t, []readLineResult{{"aaaaaaa", false}}, readAllLines(t, "aaaaaaa\r", 8))
	require.Equal(t, []readLineResult{{"aaaaaaa", false}}, readAllLines(t, "aaaaaaa\r\n", 8))
}

func TestLineReaderKeepsLoneCRLineAtEOF(t *testing.T) {
	// a final line that is only \r is an empty line, not the end of input
	require.Equal(t, []readLineResult{{"a", false}, {"", false}}, readAllLines(t, "a\n\r", 8))
}

type errAfterReader struct {
	data string
	err  error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestLineReaderReportsErrorAfterExactCap(t *testing.T) {
	boom := errors.New("input/output error")
	reader := newLineReader(&errAfterReader{data: "aaaaaaaa", err: boom}, 8)
	line, _, err := reader.readLine()
	require.NoError(t, err)
	require.Equal(t, "aaaaaaaa", line)
	_, _, err = reader.readLine()
	require.ErrorIs(t, err, boom)
}

// failingReader serves data, then fails like a file that hits an I/O error.
type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func newReadErrorTestRequest(t *testing.T, id string) (*Request, *contextargs.Context) {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   id,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	request := &Request{
		ID:         id,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:  "test",
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"needle"},
			}},
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))
	return request, contextargs.NewWithInput(t.Context(), "file.txt")
}

// A read error after a match must not drop the match: it is a real finding.
func TestProcessReaderKeepsMatchesOnReadError(t *testing.T) {
	request, input := newReadErrorTestRequest(t, "testing-file-read-error")
	readErr := errors.New("input/output error")

	event, matches, err := request.processReader(&failingReader{data: []byte("needle\nmore"), err: readErr}, "file.txt", input, 0, nil)
	require.NoError(t, err)
	require.NotNil(t, event)
	require.Len(t, matches, 1)
	require.Len(t, event.Results, 1)

	// With nothing found, the read error is still reported.
	_, _, err = request.processReader(&failingReader{data: []byte("nothing\n"), err: readErr}, "file.txt", input, 0, nil)
	require.ErrorIs(t, err, readErr)
}

// A line split by the cap is still one line: matches after it report the
// right line number.
func TestFileLineNumbersAfterLongLine(t *testing.T) {
	old := maxLineSize
	maxLineSize = 16
	t.Cleanup(func() { maxLineSize = old })

	request, input := newReadErrorTestRequest(t, "testing-file-line-numbers")
	data := strings.Repeat("a", 50) + "\nneedle\n"
	_, matches, err := request.processReader(strings.NewReader(data), "file.txt", input, 0, nil)
	require.NoError(t, err)
	require.Len(t, matches, 1)
	require.Equal(t, 2, matches[0].Line)
}

// A file that is empty from the start still has its one empty token matched,
// so a negative matcher can report it.
func TestFileExecuteWithAndConditionEmptyFile(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-and-empty-file"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Name:     "test",
				Part:     "raw",
				Type:     matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words:    []string{"needle"},
				Negative: true,
			}},
			MatchersCondition: "and",
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "empty.txt"), nil, permissionutil.TempFilePermission))

	var matched int
	input := contextargs.NewWithInput(t.Context(), filepath.Join(tempDir, "empty.txt"))
	err := request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		matched += len(event.Results)
	})
	require.NoError(t, err)
	require.Equal(t, 1, matched, "an empty file was not matched against the negative matcher")
}

// Content read together with a read error is returned before the error.
func TestLineReaderReturnsBufferedContentBeforeError(t *testing.T) {
	boom := errors.New("input/output error")
	reader := newLineReader(&errAfterReader{data: "aaaaaaaaX", err: boom}, 8)
	line, more, err := reader.readLine()
	require.NoError(t, err)
	require.Equal(t, "aaaaaaaa", line)
	require.True(t, more)
	line, _, err = reader.readLine()
	require.NoError(t, err)
	require.Equal(t, "X", line)
	_, _, err = reader.readLine()
	require.ErrorIs(t, err, boom)
}

// oneShotErrorReader serves data, fails once, then reports a clean EOF, the way
// a reader can after a transient error.
type oneShotErrorReader struct {
	data   string
	err    error
	failed bool
}

func (r *oneShotErrorReader) Read(p []byte) (int, error) {
	if r.data != "" {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if !r.failed {
		r.failed = true
		return 0, r.err
	}
	return 0, io.EOF
}

// A saved read error is not replaced by the EOF that follows while the
// buffered content is being returned.
func TestLineReaderKeepsSavedErrorAfterBufferedContent(t *testing.T) {
	boom := errors.New("input/output error")
	reader := newLineReader(&oneShotErrorReader{data: "aaaaaaaaX", err: boom}, 8)
	for range 2 {
		_, _, err := reader.readLine()
		require.NoError(t, err)
	}
	_, _, err := reader.readLine()
	require.ErrorIs(t, err, boom, "the read error was replaced by the EOF after it")
}

// A read that fails before any data is not an empty file: no match, and the
// error is reported.
func TestFileExecuteWithAndConditionReadErrorBeforeData(t *testing.T) {
	request, input := newReadErrorTestRequest(t, "testing-file-and-read-error")
	request.Matchers[0].Negative = true
	request.MatchersCondition = "and"
	require.NoError(t, request.Compile(request.options))
	readErr := errors.New("input/output error")

	event, matches, err := request.processReader(&failingReader{err: readErr}, "file.txt", input, 0, nil)
	require.ErrorIs(t, err, readErr)
	require.Nil(t, event)
	require.Empty(t, matches)
}

type countingProgress struct {
	progress.Progress
	requests atomic.Int64
	failed   atomic.Int64
}

func (c *countingProgress) IncrementRequests() {
	c.requests.Add(1)
	c.Progress.IncrementRequests()
}

func (c *countingProgress) IncrementFailedRequestsBy(count int64) {
	c.failed.Add(count)
	c.Progress.IncrementFailedRequestsBy(count)
}

func TestFileDecompressorMaxSize(t *testing.T) {
	// Create uncompressed data: EARLY_DATA at start, 128KB of padding, then LATE_DATA.
	var rawData bytes.Buffer
	rawData.WriteString("EARLY_DATA\n")
	rawData.Write(bytes.Repeat([]byte("A"), 128*1024))
	rawData.WriteString("\nLATE_DATA\n")
	gzData := gzipFile(t, rawData.Bytes())

	// Same >64KB payload with a corrupted gzip trailer: stops cleanly if
	// decompression stops at max-size (64kb), proving bounded lazy streaming.
	corruptTailGZ := append([]byte(nil), gzData...)
	corruptTailGZ[len(corruptTailGZ)-1] ^= 0xff

	// Smaller (>4KB so archives.Identify detects gzip) non-matching payload with
	// a corrupted gzip trailer within max-size: must fail the request.
	var smallNoMatch bytes.Buffer
	smallNoMatch.WriteString("NO_MATCH\n")
	smallNoMatch.Write(bytes.Repeat([]byte("B"), 8*1024))
	smallNoMatch.WriteString("\n")
	corruptNoMatchGZ := gzipFile(t, smallNoMatch.Bytes())
	corruptNoMatchGZ[len(corruptNoMatchGZ)-1] ^= 0xff

	// Smaller payload that matches before hitting a corrupted gzip trailer within
	// max-size: must preserve the earlier match rather than dropping it.
	var smallMatch bytes.Buffer
	smallMatch.WriteString("EARLY_DATA\n")
	smallMatch.Write(bytes.Repeat([]byte("B"), 8*1024))
	smallMatch.WriteString("\n")
	corruptWithMatchGZ := gzipFile(t, smallMatch.Bytes())
	corruptWithMatchGZ[len(corruptWithMatchGZ)-1] ^= 0xff

	tests := []struct {
		name           string
		archiveBytes   []byte
		maxSize        string
		wantEarlyMatch bool
		wantLateMatch  bool
		wantCallbacks  int
		wantRequests   int64
		wantFailed     int64
	}{
		{
			name:           "enforces max-size without temp file",
			archiveBytes:   gzData,
			maxSize:        "64kb",
			wantEarlyMatch: true,
			wantLateMatch:  false,
			wantCallbacks:  1,
			wantRequests:   1,
			wantFailed:     0,
		},
		{
			name:           "max-size no reads full decompressed stream without temp file",
			archiveBytes:   gzData,
			maxSize:        "no",
			wantEarlyMatch: true,
			wantLateMatch:  true,
			wantCallbacks:  1,
			wantRequests:   1,
			wantFailed:     0,
		},
		{
			name:           "stops decompressing at max-size before corrupt trailer",
			archiveBytes:   corruptTailGZ,
			maxSize:        "64kb",
			wantEarlyMatch: true,
			wantLateMatch:  false,
			wantCallbacks:  1,
			wantRequests:   1,
			wantFailed:     0,
		},
		{
			name:           "reports decompression error on corrupt stream without prior match",
			archiveBytes:   corruptNoMatchGZ,
			maxSize:        "1Gb",
			wantEarlyMatch: false,
			wantLateMatch:  false,
			wantCallbacks:  0,
			wantRequests:   0,
			wantFailed:     1,
		},
		{
			name:           "preserves earlier match on corrupt stream within max-size",
			archiveBytes:   corruptWithMatchGZ,
			maxSize:        "1Gb",
			wantEarlyMatch: true,
			wantLateMatch:  false,
			wantCallbacks:  1,
			wantRequests:   1,
			wantFailed:     0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inputDir := t.TempDir()
			gzFilePath := filepath.Join(inputDir, "test.gz")
			require.NoError(t, os.WriteFile(gzFilePath, tc.archiveBytes, permissionutil.TempFilePermission))

			options := testutils.DefaultOptions.Copy()
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			templateID := "testing-decompressor-max-size"
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   templateID,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			prog := &countingProgress{Progress: executerOpts.Progress}
			executerOpts.Progress = prog

			request := &Request{
				ID:          templateID,
				MaxSize:     tc.maxSize,
				NoRecursive: false,
				Extensions:  []string{"all"},
				Archive:     true,
				Operators: operators.Operators{
					Matchers: []*matchers.Matcher{
						{
							Name:  "early-match",
							Part:  "raw",
							Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
							Words: []string{"EARLY_DATA"},
						},
						{
							Name:  "late-match",
							Part:  "raw",
							Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
							Words: []string{"LATE_DATA"},
						},
					},
				},
				options: executerOpts,
			}
			require.NoError(t, request.Compile(executerOpts))

			// Redirect process temp dir after testutils.Init and Compile so any temp
			// file created during decompression shows up in watchTmpDir.
			watchTmpDir := t.TempDir()
			t.Setenv("TMPDIR", watchTmpDir)
			t.Setenv("TMP", watchTmpDir)
			t.Setenv("TEMP", watchTmpDir)

			var (
				mu           sync.Mutex
				matchedNames []string
				callbacks    int
				sawTempFiles int
				firstReadErr error
			)
			input := contextargs.NewWithInput(t.Context(), inputDir)
			err := request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
				entries, readErr := os.ReadDir(watchTmpDir)
				mu.Lock()
				defer mu.Unlock()
				callbacks++
				if readErr != nil && firstReadErr == nil {
					firstReadErr = readErr
				}
				if readErr == nil && len(entries) > sawTempFiles {
					sawTempFiles = len(entries)
				}
				for _, res := range event.Results {
					if res.MatcherName != "" {
						matchedNames = append(matchedNames, res.MatcherName)
					}
				}
			})
			require.NoError(t, err)
			require.NoError(t, firstReadErr)

			entries, err := os.ReadDir(watchTmpDir)
			require.NoError(t, err)
			require.Empty(t, entries, "decompressor should not create temp files")
			require.Zero(t, sawTempFiles, "decompressor should stream directly without writing temp files")

			require.Equal(t, tc.wantCallbacks, callbacks)
			require.Equal(t, tc.wantRequests, prog.requests.Load())
			require.Equal(t, tc.wantFailed, prog.failed.Load())

			if tc.wantEarlyMatch {
				require.Contains(t, matchedNames, "early-match")
			} else {
				require.NotContains(t, matchedNames, "early-match")
			}
			if tc.wantLateMatch {
				require.Contains(t, matchedNames, "late-match")
			} else {
				require.NotContains(t, matchedNames, "late-match")
			}
		})
	}
}

func TestFileArchiveExtractorContinuesAfterEntryScanError(t *testing.T) {
	// Build a two-entry ZIP where the first entry has a corrupted CRC (causing
	// archive/zip to return zip.ErrChecksum) and the second entry matches.
	corruptPayload := []byte("CORRUPT_ENTRY_PAYLOAD\n")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w1, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "corrupt.txt",
		Method: zip.Store,
	})
	require.NoError(t, err)
	_, err = w1.Write(corruptPayload)
	require.NoError(t, err)
	w2, err := zw.Create("match.txt")
	require.NoError(t, err)
	_, err = w2.Write([]byte("SECOND_ENTRY_MATCH\n"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	zipBytes := zipBuf.Bytes()
	idx := bytes.Index(zipBytes, corruptPayload)
	require.NotEqual(t, -1, idx, "stored payload should appear verbatim in zip archive")
	zipBytes[idx] ^= 0xff

	inputDir := t.TempDir()
	zipPath := filepath.Join(inputDir, "two-entries.zip")
	require.NoError(t, os.WriteFile(zipPath, zipBytes, permissionutil.TempFilePermission))

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	templateID := "testing-extractor-entry-error"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	prog := &countingProgress{Progress: executerOpts.Progress}
	executerOpts.Progress = prog

	request := &Request{
		ID:          templateID,
		MaxSize:     "1Mb",
		NoRecursive: false,
		Extensions:  []string{"all"},
		Archive:     true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{
				{
					Name:  "second-entry-match",
					Part:  "raw",
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Words: []string{"SECOND_ENTRY_MATCH"},
				},
			},
		},
		options: executerOpts,
	}
	require.NoError(t, request.Compile(executerOpts))

	var (
		mu           sync.Mutex
		matchedNames []string
	)
	input := contextargs.NewWithInput(t.Context(), inputDir)
	err = request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
		mu.Lock()
		defer mu.Unlock()
		for _, res := range event.Results {
			if res.MatcherName != "" {
				matchedNames = append(matchedNames, res.MatcherName)
			}
		}
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), prog.failed.Load(), "corrupt entry should be counted as failed")
	require.Equal(t, int64(1), prog.requests.Load(), "second entry should still be scanned")
	require.Contains(t, matchedNames, "second-entry-match")
}
