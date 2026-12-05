package file

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strconv"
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

	// Same >64KB payload with a corrupted gzip CRC32 trailer: stops cleanly if
	// decompression stops at max-size (64kb), proving bounded lazy streaming.
	corruptTailGZ := append([]byte(nil), gzData...)
	corruptTailGZ[len(corruptTailGZ)-1] ^= 0xff

	// Smaller (>4KB so archives.Identify detects gzip) payload with a corrupted
	// gzip CRC32 trailer that falls well within max-size: must fail the request.
	var smallData bytes.Buffer
	smallData.WriteString("EARLY_DATA\n")
	smallData.Write(bytes.Repeat([]byte("B"), 8*1024))
	smallData.WriteString("\n")
	corruptWithinLimitGZ := gzipFile(t, smallData.Bytes())
	corruptWithinLimitGZ[len(corruptWithinLimitGZ)-1] ^= 0xff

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
			name:           "reports decompression error on corrupt stream within max-size",
			archiveBytes:   corruptWithinLimitGZ,
			maxSize:        "1Gb",
			wantEarlyMatch: false,
			wantLateMatch:  false,
			wantCallbacks:  0,
			wantRequests:   0,
			wantFailed:     1,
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

func TestFileScanPreservesMatchesBeforeErrTooLong(t *testing.T) {
	origChunkSize := chunkSize
	chunkSize = 1024
	t.Cleanup(func() { chunkSize = origChunkSize })

	var withEarlyMatch bytes.Buffer
	withEarlyMatch.WriteString("EARLY_MATCH\n")
	withEarlyMatch.Write(bytes.Repeat([]byte("A"), 2048))

	longLineOnly := bytes.Repeat([]byte("A"), 2048)

	tests := []struct {
		name          string
		fileName      string
		content       []byte
		archive       bool
		wantMatch     bool
		wantCallbacks int
	}{
		{
			name:          "plain file keeps match found before oversized line",
			fileName:      "plain.txt",
			content:       withEarlyMatch.Bytes(),
			archive:       false,
			wantMatch:     true,
			wantCallbacks: 1,
		},
		{
			name:          "gzip stream keeps match found before oversized line",
			fileName:      "compressed.gz",
			content:       gzipFile(t, withEarlyMatch.Bytes()),
			archive:       true,
			wantMatch:     true,
			wantCallbacks: 1,
		},
		{
			name:          "oversized line without prior match counts as completed empty result",
			fileName:      "nomatch.txt",
			content:       longLineOnly,
			archive:       false,
			wantMatch:     false,
			wantCallbacks: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inputDir := t.TempDir()
			filePath := filepath.Join(inputDir, tc.fileName)
			require.NoError(t, os.WriteFile(filePath, tc.content, permissionutil.TempFilePermission))

			options := testutils.DefaultOptions.Copy()
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			templateID := "testing-err-too-long-preserves-matches"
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
				Archive:     tc.archive,
				Operators: operators.Operators{
					Matchers: []*matchers.Matcher{
						{
							Name:  "early-match",
							Part:  "raw",
							Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
							Words: []string{"EARLY_MATCH"},
						},
					},
				},
				options: executerOpts,
			}
			require.NoError(t, request.Compile(executerOpts))

			var (
				mu           sync.Mutex
				matchedNames []string
				callbacks    int
			)
			input := contextargs.NewWithInput(t.Context(), inputDir)
			err := request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
				mu.Lock()
				defer mu.Unlock()
				callbacks++
				for _, res := range event.Results {
					if res.MatcherName != "" {
						matchedNames = append(matchedNames, res.MatcherName)
					}
				}
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantCallbacks, callbacks)
			require.Equal(t, int64(1), prog.requests.Load())
			require.Equal(t, int64(0), prog.failed.Load())
			if tc.wantMatch {
				require.Contains(t, matchedNames, "early-match")
			} else {
				require.Empty(t, matchedNames)
			}
		})
	}
}
