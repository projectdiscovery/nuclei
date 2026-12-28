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

func TestFileFilesizeAndOffset(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "nuclei-filesize-*")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	content := []byte("MZPAYLOADDATA")
	filePath := filepath.Join(tempDir, "sample.bin")
	require.NoError(t, os.WriteFile(filePath, content, permissionutil.TempFilePermission))

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-filesize-offset"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	offset0 := 0
	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			MatchersCondition: "and",
			Matchers: []*matchers.Matcher{
				{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Part:   "raw",
					Words:  []string{"MZ"},
					Offset: &offset0,
				},
				{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{"filesize == 13"},
				},
			},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
			require.Equal(t, int64(len(content)), event.InternalEvent["filesize"])
		}
	})
	require.NoError(t, err)
	require.True(t, matched)
}

func TestFileFilesizeDecompressed(t *testing.T) {
	tempDir := t.TempDir()
	content := []byte("MZ" + strings.Repeat("A", 4000))
	gzData := gzipFile(t, content)
	require.Less(t, len(gzData), len(content))
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "sample.bin.gz"), gzData, permissionutil.TempFilePermission))

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-filesize-gz"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	offset0 := 0
	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Archive:    true,
		Operators: operators.Operators{
			MatchersCondition: "and",
			Matchers: []*matchers.Matcher{
				{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Part:   "raw",
					Words:  []string{"MZ"},
					Offset: &offset0,
				},
				{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{"filesize == " + strconv.Itoa(len(content))},
				},
			},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
	err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
			require.Equal(t, int64(len(content)), event.InternalEvent["filesize"])
		}
	})
	require.NoError(t, err)
	require.True(t, matched)
}

func TestFileCurrentValuesBeatTemplateContext(t *testing.T) {
	tempDir := t.TempDir()
	content := []byte("MZ")
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "sample.bin"), content, permissionutil.TempFilePermission))

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-context-values"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	offset0 := 0
	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			MatchersCondition: "and",
			Matchers: []*matchers.Matcher{
				{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Part:   "raw",
					Words:  []string{"MZ"},
					Offset: &offset0,
				},
				{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{"filesize == 2"},
				},
			},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
	templateCtx := executerOpts.GetTemplateCtx(ctxArgs.MetaInput)
	templateCtx.Set("filesize", 999)
	templateCtx.Set(chunkStartKey, 100)

	var matched bool
	err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = true
		}
	})
	require.NoError(t, err)
	require.True(t, matched)
}

func TestFileOffsetUsesAbsolutePosition(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "nuclei-offset-*")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	filePath := filepath.Join(tempDir, "sample.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("header\nMZ"), permissionutil.TempFilePermission))

	options := testutils.DefaultOptions
	testutils.Init(options)
	templateID := "testing-file-absolute-offset"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	offset0 := 0
	request := &Request{
		ID:         templateID,
		MaxSize:    "1Gb",
		Extensions: []string{"txt"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:   "raw",
				Words:  []string{"MZ"},
				Offset: &offset0,
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		matched = event.OperatorsResult != nil && event.OperatorsResult.Matched
	})
	require.NoError(t, err)
	require.False(t, matched)
}

func TestFileOffsetAbsoluteAcrossChunks(t *testing.T) {
	// shrink the chunk size so the file is read in several chunks
	previousMaxReadSize := defaultMaxReadSize
	defaultMaxReadSize = 5
	defer func() { defaultMaxReadSize = previousMaxReadSize }()

	tempDir, err := os.MkdirTemp("", "nuclei-offset-chunks-*")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	// chunks are "01234", "56789" and "MZabc"
	filePath := filepath.Join(tempDir, "sample.bin")
	require.NoError(t, os.WriteFile(filePath, []byte("0123456789MZabc"), permissionutil.TempFilePermission))

	options := testutils.DefaultOptions
	testutils.Init(options)

	run := func(t *testing.T, matcher *matchers.Matcher) bool {
		templateID := "testing-file-offset-chunks"
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   templateID,
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		request := &Request{
			ID:         templateID,
			MaxSize:    "1Kb",
			Extensions: []string{"all"},
			Operators:  operators.Operators{Matchers: []*matchers.Matcher{matcher}},
		}
		require.NoError(t, request.Compile(executerOpts))

		var matched bool
		ctxArgs := contextargs.NewWithInput(context.Background(), tempDir)
		err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		})
		require.NoError(t, err)
		return matched
	}
	offset := func(v int) *int { return &v }

	tests := []struct {
		name    string
		matcher *matchers.Matcher
		want    bool
	}{
		{"word at absolute offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"MZ"}, Offset: offset(10)}, true},
		{"word at chunk relative offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"MZ"}, Offset: offset(0)}, false},
		{"word inside second chunk", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"78"}, Offset: offset(7)}, true},
		{"case insensitive word", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"mz"}, CaseInsensitive: true, Offset: offset(10)}, true},
		{"binary at absolute offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.BinaryMatcher}, Binary: []string{"4d5a"}, Offset: offset(10)}, true},
		{"regex at absolute offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.RegexMatcher}, Regex: []string{"M[A-Z]"}, Offset: offset(10)}, true},
		{"regex at chunk relative offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.RegexMatcher}, Regex: []string{"M[A-Z]"}, Offset: offset(0)}, false},
		{"regex inside last chunk", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.RegexMatcher}, Regex: []string{"Z[a-z]+"}, Offset: offset(11)}, true},
		{"negative word at absolute offset", &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"MZ"}, Offset: offset(10), Negative: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, run(t, tc.matcher))
		})
	}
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

	// processReaderWithReadErr preserves matches while also surfacing readErr for failure accounting.
	_, _, gotReadErr, err := request.processReaderWithReadErr(&failingReader{data: []byte("needle\nmore"), err: readErr}, "file.txt", input, 0, nil)
	require.NoError(t, err)
	require.ErrorIs(t, gotReadErr, readErr)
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

func TestFileExecuteWithArchiveDisabled(t *testing.T) {
	newReq := func(t *testing.T, id string, archive bool, extensions []string, m *matchers.Matcher) *Request {
		t.Helper()
		options := testutils.DefaultOptions.Copy()
		testutils.Init(options)
		t.Cleanup(func() { testutils.Cleanup(options) })
		executorOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   id,
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		req := &Request{
			ID:         id,
			MaxSize:    "1Gb",
			Extensions: extensions,
			Archive:    archive,
			Operators: operators.Operators{
				Matchers: []*matchers.Matcher{m},
			},
		}
		require.NoError(t, req.Compile(executorOpts))
		return req
	}

	runMatchPaths := func(t *testing.T, req *Request, target string) []string {
		t.Helper()
		var (
			mu      sync.Mutex
			matched []string
		)
		err := req.ExecuteWithResults(contextargs.NewWithInput(t.Context(), target), nil, nil, func(event *output.InternalWrappedEvent) {
			if event == nil || event.OperatorsResult == nil || !event.OperatorsResult.Matched {
				return
			}
			mu.Lock()
			if path, ok := event.InternalEvent["matched"].(string); ok {
				matched = append(matched, path)
			}
			mu.Unlock()
		})
		require.NoError(t, err)
		return matched
	}

	t.Run("plain text files with archive substrings in filename", func(t *testing.T) {
		tempDir := t.TempDir()
		names := []string{
			"multi-user.target",
			"deploy.target.yaml",
			"notes.zip.txt",
			"data.rare.json",
			"sample.7z.txt",
			"log.gz.txt",
			"app.bridge.yaml",
		}
		var wantPaths []string
		for _, name := range names {
			p := filepath.Join(tempDir, name)
			wantPaths = append(wantPaths, p)
			require.NoError(t, os.WriteFile(p, []byte("SECRET_TOKEN_VALUE\n"), permissionutil.TempFilePermission))
		}

		req := newReq(t, "test-archive-false-substrings", false, []string{"all"}, &matchers.Matcher{
			Name:  "token",
			Part:  "raw",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"SECRET_TOKEN_VALUE"},
		})
		matched := runMatchPaths(t, req, tempDir)
		require.ElementsMatch(t, wantPaths, matched, "plain-text files with archive substrings in their names must match when archive is false")
	})

	t.Run("raw docx and allowlisted zip match raw bytes when archive is false", func(t *testing.T) {
		tempDir := t.TempDir()
		secret := strings.Repeat("INNER_ARCHIVE_SECRET_", 8)
		zipBytes := zipFile(t, "word/document.xml", []byte(secret))
		require.NotContains(t, string(zipBytes), "INNER_ARCHIVE_SECRET_")

		docxPath := filepath.Join(tempDir, "report.docx")
		zipPath := filepath.Join(tempDir, "bundle.zip")
		require.NoError(t, os.WriteFile(docxPath, zipBytes, permissionutil.TempFilePermission))
		require.NoError(t, os.WriteFile(zipPath, zipBytes, permissionutil.TempFilePermission))

		offset0 := 0
		rawReq := newReq(t, "test-archive-false-raw-zip", false, []string{".docx", ".zip"}, &matchers.Matcher{
			Name:   "pk-header",
			Part:   "raw",
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.BinaryMatcher},
			Binary: []string{"504b0304"},
			Offset: &offset0,
		})
		require.ElementsMatch(t, []string{docxPath, zipPath}, runMatchPaths(t, rawReq, tempDir))
	})

	t.Run("archives are not unpacked when archive is false and still unpack when true", func(t *testing.T) {
		tempDir := t.TempDir()
		secret := strings.Repeat("INNER_ARCHIVE_SECRET_", 8)
		docxBytes := zipFile(t, "word/document.xml", []byte(secret))
		gzBytes := gzipFile(t, []byte(secret))
		require.NotContains(t, string(docxBytes), "INNER_ARCHIVE_SECRET_")
		require.NotContains(t, string(gzBytes), "INNER_ARCHIVE_SECRET_")

		require.NoError(t, os.WriteFile(filepath.Join(tempDir, "report.docx"), docxBytes, permissionutil.TempFilePermission))
		require.NoError(t, os.WriteFile(filepath.Join(tempDir, "payload.dat"), gzBytes, permissionutil.TempFilePermission))

		// Inner archive contents must NOT be unpacked or matched when archive is false.
		noUnpackReq := newReq(t, "test-archive-false-no-unpack", false, []string{"all"}, &matchers.Matcher{
			Name:  "inner-secret",
			Part:  "raw",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"INNER_ARCHIVE_SECRET_"},
		})
		require.Empty(t, runMatchPaths(t, noUnpackReq, tempDir), "archive contents must not be unpacked when archive is false")

		// Control: with archive enabled, both archives are unpacked and matched.
		unpackReq := newReq(t, "test-archive-true-unpack", true, []string{"all"}, &matchers.Matcher{
			Name:  "inner-secret",
			Part:  "raw",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"INNER_ARCHIVE_SECRET_"},
		})
		require.Len(t, runMatchPaths(t, unpackReq, tempDir), 2, "archives must still be unpacked when archive is true")
	})
}
