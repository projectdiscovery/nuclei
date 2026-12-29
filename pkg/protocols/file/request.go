package file

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/docker/go-units"
	"github.com/mholt/archives"
	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	sliceutil "github.com/projectdiscovery/utils/slice"
	syncutil "github.com/projectdiscovery/utils/sync"
)

var _ protocols.Request = &Request{}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.FileProtocol
}

type FileMatch struct {
	Data      string
	Line      int
	ByteIndex int
	Match     bool
	Extract   bool
	Expr      string
	Raw       string
}

var errEmptyResult = errors.New("Empty result")

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, metadata, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	// syncutil.New rejects a size below 1, so a -bs below 1 reads one file at a time.
	bulkSize := max(request.options.Options.BulkSize, 1)

	wg, err := syncutil.New(syncutil.WithSize(bulkSize)) //nolint:varnamelen // wg names the group throughout
	if err != nil {
		return err
	}
	if input.MetaInput.Input == "" {
		return errors.New("input cannot be empty file or folder expected")
	}
	err = request.getInputPaths(input.Context(), input.MetaInput.Input, func(filePath string) error {
		if err := wg.AddWithContext(input.Context()); err != nil {
			return err
		}
		go func(filePath string) {
			defer wg.Done()

			if IsSMBPath(filePath) {
				request.options.Progress.AddToTotal(1)
				body, err := request.readSMBFile(input.Context(), filePath)
				if err != nil {
					gologger.Error().Msgf("%s\n", err)
					request.options.Progress.IncrementFailedRequestsBy(1)
					return
				}
				reader := strings.NewReader(body)
				event, fileMatches, err := request.processReader(reader, filePath, input, int64(len(body)), previous)
				if err != nil {
					if errors.Is(err, errEmptyResult) {
						request.options.Progress.IncrementRequests()
						return
					}
					gologger.Error().Msgf("%s\n", err)
					request.options.Progress.IncrementFailedRequestsBy(1)
					return
				}
				dumpResponse(event, request.options, request.debugRedactor, fileMatches, filePath)
				callback(event)
				request.options.Progress.IncrementRequests()
				return
			}

			var (
				format archives.Format
				stream io.Reader
			)
			if request.Archive {
				fi, err := os.Open(filePath)
				if err != nil {
					gologger.Error().Msgf("%s\n", err)
					return
				}
				defer func() {
					_ = fi.Close()
				}()
				format, stream, _ = archives.Identify(input.Context(), filePath, fi)
			}
			switch {
			case format != nil:
				switch archiveInstance := format.(type) {
				case archives.Extractor:
					err := archiveInstance.Extract(input.Context(), stream, func(ctx context.Context, file archives.FileInfo) error {
						if !request.validatePath("/", file.Name(), true) {
							return nil
						}
						// every new file in the compressed multi-file archive counts 1
						request.options.Progress.AddToTotal(1)
						archiveFileName := filepath.Join(filePath, file.Name())
						reader, err := file.Open()
						if err != nil {
							gologger.Error().Msgf("%s\n", err)
							return err
						}
						defer func() {
							_ = reader.Close()
						}()
						event, fileMatches, err := request.processReader(reader, archiveFileName, input, file.Size(), previous)
						if err != nil {
							if errors.Is(err, errEmptyResult) {
								// no matches but one file elaborated
								request.options.Progress.IncrementRequests()
								return nil
							}
							gologger.Error().Msgf("%s\n", err)
							// error while elaborating the file
							request.options.Progress.IncrementFailedRequestsBy(1)
							return err
						}
						dumpResponse(event, request.options, request.debugRedactor, fileMatches, filePath)
						callback(event)
						// file elaborated and matched
						request.options.Progress.IncrementRequests()
						return nil
					})
					if err != nil {
						gologger.Error().Msgf("%s\n", err)
						return
					}
				case archives.Decompressor:
					// compressed archive - contains only one file => increments the counter by 1
					request.options.Progress.AddToTotal(1)
					reader, err := archiveInstance.OpenReader(stream)
					if err != nil {
						gologger.Error().Msgf("%s\n", err)
						// error while elaborating the file
						request.options.Progress.IncrementFailedRequestsBy(1)
						return
					}
					defer func() {
						_ = reader.Close()
					}()
					event, fileMatches, readErr, err := request.processReaderWithReadErr(reader, filePath, input, -1, previous)
					if err != nil {
						if errors.Is(err, errEmptyResult) {
							// no matches but one file elaborated
							request.options.Progress.IncrementRequests()
							return
						}
						gologger.Error().Msgf("%s\n", err)
						// error while elaborating the file
						request.options.Progress.IncrementFailedRequestsBy(1)
						return
					}
					dumpResponse(event, request.options, request.debugRedactor, fileMatches, filePath)
					callback(event)
					if readErr != nil {
						request.options.Progress.IncrementFailedRequestsBy(1)
						return
					}
					// file elaborated and matched
					request.options.Progress.IncrementRequests()
				}
			default:
				// normal file - increments the counter by 1
				request.options.Progress.AddToTotal(1)
				event, fileMatches, err := request.processFile(filePath, input, previous)
				if err != nil {
					if errors.Is(err, errEmptyResult) {
						// no matches but one file elaborated
						request.options.Progress.IncrementRequests()
						return
					}
					gologger.Error().Msgf("%s\n", err)
					// error while elaborating the file
					request.options.Progress.IncrementFailedRequestsBy(1)
					return
				}
				dumpResponse(event, request.options, request.debugRedactor, fileMatches, filePath)
				callback(event)
				// file elaborated and matched
				request.options.Progress.IncrementRequests()
			}
		}(filePath)
		return nil
	})

	wg.Wait()
	if err := input.Context().Err(); err != nil {
		return err
	}
	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, "could not send file request")
	}
	return nil
}

func (request *Request) processFile(filePath string, input *contextargs.Context, previousInternalEvent output.InternalEvent) (*output.InternalWrappedEvent, []FileMatch, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, nil, errors.Errorf("Could not open file path %s: %s\n", filePath, err)
	}
	defer func() {
		_ = file.Close()
	}()

	stat, err := file.Stat()
	if err != nil {
		return nil, nil, errors.Errorf("Could not stat file path %s: %s\n", filePath, err)
	}
	if request.maxSize >= 0 && stat.Size() >= request.maxSize {
		maxSizeString := units.HumanSize(float64(request.maxSize))
		gologger.Verbose().Msgf("Limiting %s processed data to %s bytes: exceeded max size\n", filePath, maxSizeString)
	}

	return request.processReader(file, filePath, input, stat.Size(), previousInternalEvent)
}

func (request *Request) processReader(reader io.Reader, filePath string, input *contextargs.Context, totalBytes int64, previousInternalEvent output.InternalEvent) (*output.InternalWrappedEvent, []FileMatch, error) {
	event, fileMatches, _, err := request.processReaderWithReadErr(reader, filePath, input, totalBytes, previousInternalEvent)
	return event, fileMatches, err
}

type countingReader struct {
	reader io.Reader
	n      int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.n += int64(n)
	return n, err
}

// processReaderWithReadErr scans reader like processReader and also returns
// readErr, the read failure that ended the scan after matches were found, so
// the caller can count the request as failed. If nothing matched, err carries
// that failure too.
func (request *Request) processReaderWithReadErr(reader io.Reader, filePath string, input *contextargs.Context, totalBytes int64, previousInternalEvent output.InternalEvent) (event *output.InternalWrappedEvent, fileMatches []FileMatch, readErr, err error) {
	fileReader := reader
	if request.maxSize >= 0 { // max-size: no (-1) reads the whole file
		fileReader = io.LimitReader(reader, request.maxSize)
	}
	var counter *countingReader
	if totalBytes < 0 {
		counter = &countingReader{reader: fileReader}
		fileReader = counter
	}
	fileMatches, opResult, readErr := request.findMatchesWithReader(fileReader, input, filePath, totalBytes, previousInternalEvent)
	if opResult == nil && len(fileMatches) == 0 {
		if readErr != nil {
			return nil, nil, readErr, readErr
		}
		return nil, nil, nil, errEmptyResult
	}
	if readErr != nil {
		// Matches found before the read failed are real findings: report them
		// instead of dropping them, and surface the truncated scan as a warning.
		gologger.Warning().Msgf("%s: scan stopped early, reporting the matches found so far: %s\n", filePath, readErr)
	}
	if totalBytes < 0 && counter != nil {
		totalBytes = counter.n
	}

	// build event structure to interface with internal logic
	return request.buildEvent(input.MetaInput.Input, filePath, totalBytes, fileMatches, opResult, previousInternalEvent), fileMatches, readErr, nil
}

func (request *Request) findMatchesWithReader(reader io.Reader, input *contextargs.Context, filePath string, totalBytes int64, previous output.InternalEvent) ([]FileMatch, *operators.Result, error) {
	var bytesCount, linesCount, wordsCount int
	isResponseDebug := request.options.Options.Debug || request.options.Options.DebugResponse
	totalBytesString := "unknown"
	if totalBytes >= 0 {
		totalBytesString = units.BytesSize(float64(totalBytes))
	}

	// we are forced to check if the whole file needs to be elaborated
	// - matchers-condition option set to AND
	hasAndCondition := request.CompiledOperators.GetMatchersCondition() == matchers.ANDCondition
	hasOffsetMatcher := false
	// - any matcher has AND condition or an absolute offset
	for _, matcher := range request.CompiledOperators.Matchers {
		if matcher.Offset != nil {
			hasOffsetMatcher = true
		}
		if hasAndCondition && hasOffsetMatcher {
			break
		}
		if matcher.GetCondition() == matchers.ANDCondition {
			hasAndCondition = true
		}
	}

	var fileMatches []FileMatch
	var opResult *operators.Result

	// processChunk matches and extracts one chunk (a line, or the whole file
	// content for AND matchers) and records the results.
	//
	// more is true when lineContent is a piece of a line longer than the line
	// limit and the next chunk continues the same line, so the line count must
	// not advance yet.
	processChunk := func(lineContent string, more bool) {
		n := len(lineContent)

		// update counters
		currentBytes := bytesCount + n
		processedBytes := units.BytesSize(float64(currentBytes))

		gologger.Verbose().Msgf("[%s] Processing file %s chunk %s/%s", request.options.TemplateID, filePath, processedBytes, totalBytesString)
		dslMap := request.responseToDSLMap(lineContent, input.MetaInput.Input, filePath, totalBytes)
		maps.Copy(dslMap, previous)
		dslMap[chunkStartKey] = bytesCount
		// add vars to template context
		request.options.AddTemplateVars(input.MetaInput, request.Type(), request.ID, dslMap)
		// add template context variables to DSL map
		if request.options.HasTemplateCtx(input.MetaInput) {
			dslMap = generators.MergeMaps(dslMap, request.options.GetTemplateCtx(input.MetaInput).GetAll())
		}
		// the context is shared between files in flow and multi protocol
		// templates, so keep this file's own values after the merge
		dslMap[chunkStartKey] = bytesCount
		dslMap["filesize"] = totalBytes
		discardEvent := eventcreator.CreateEvent(request, dslMap, isResponseDebug)
		newOpResult := discardEvent.OperatorsResult
		if newOpResult != nil {
			if opResult == nil {
				opResult = newOpResult
			} else {
				opResult.Merge(newOpResult)
			}
			if newOpResult.Matched || newOpResult.Extracted {
				if newOpResult.Extracts != nil {
					for expr, extracts := range newOpResult.Extracts {
						for _, extract := range extracts {
							fileMatches = append(fileMatches, FileMatch{
								Data:      extract,
								Extract:   true,
								Line:      linesCount + 1,
								ByteIndex: bytesCount,
								Expr:      expr,
								Raw:       lineContent,
							})
						}
					}
				}
				if newOpResult.Matches != nil {
					for expr, matches := range newOpResult.Matches {
						for _, match := range matches {
							fileMatches = append(fileMatches, FileMatch{
								Data:      match,
								Match:     true,
								Line:      linesCount + 1,
								ByteIndex: bytesCount,
								Expr:      expr,
								Raw:       lineContent,
							})
						}
					}
				}
				for _, outputExtract := range newOpResult.OutputExtracts {
					fileMatches = append(fileMatches, FileMatch{
						Data:      outputExtract,
						Match:     true,
						Line:      linesCount + 1,
						ByteIndex: bytesCount,
						Expr:      outputExtract,
						Raw:       lineContent,
					})
				}
			}
		}

		if !more {
			linesCount += 1 + strings.Count(lineContent, "\n")
		}
		wordsCount += strings.Count(lineContent, " ")
		bytesCount = currentBytes
	}

	if hasAndCondition || hasOffsetMatcher {
		failed := &failureReader{reader: reader}
		scanner := bufio.NewScanner(failed)
		buffer := []byte{}
		scanner.Buffer(buffer, int(defaultMaxReadSize))
		emitted := false
		scanner.Split(func(data []byte, atEOF bool) (advance int, token []byte, err error) {
			defaultMaxReadSizeInt := int(defaultMaxReadSize)
			// >= so a chunk that exactly fills the buffer is emitted instead of
			// being mistaken for a token too long, which would silently end the scan
			if len(data) >= defaultMaxReadSizeInt {
				emitted = true
				return defaultMaxReadSizeInt, data[0:defaultMaxReadSizeInt], nil
			}
			if !atEOF {
				return 0, nil, nil
			}
			if len(data) == 0 && (emitted || failed.err != nil) {
				// After an exact-size chunk, the scanner calls once more at EOF
				// with no data. Emitting that empty token would match empty
				// content, which negative matchers treat as a finding. A file
				// that is empty from the start still emits its one empty token,
				// so its matchers run. A read that failed before any data is not
				// an empty file and emits nothing.
				return 0, nil, bufio.ErrFinalToken
			}
			return len(data), data, bufio.ErrFinalToken
		})
		for scanner.Scan() {
			text := scanner.Text()
			if totalBytes < 0 && !emitted && bytesCount == 0 {
				totalBytes = int64(len(text))
				totalBytesString = units.BytesSize(float64(totalBytes))
			}
			processChunk(text, false)
		}
		if err := scanner.Err(); err != nil {
			return fileMatches, opResult, errors.Wrap(err, "could not scan file")
		}
		return fileMatches, opResult, nil
	}

	// Line mode: bufio.Scanner stops at the first line longer than its buffer
	// and, with its error unchecked, the rest of the file was silently never
	// matched. The line reader keeps going past long lines, but bounds the
	// memory held for one line to maxLineSize: a longer line is split into
	// maxLineSize chunks that are matched one by one.
	lineReader := newLineReader(reader, int(maxLineSize))
	for {
		line, more, readErr := lineReader.readLine()
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				// matches already found are returned along with the error
				return fileMatches, opResult, errors.Wrap(readErr, "could not read file")
			}
			break
		}
		processChunk(line, more)
	}
	return fileMatches, opResult, nil
}

// failureReader remembers a read failure other than io.EOF, so the split
// function can tell an empty file from a read that failed before any data.
type failureReader struct {
	reader io.Reader
	err    error
}

func (f *failureReader) Read(p []byte) (int, error) {
	n, err := f.reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		f.err = err
	}
	return n, err
}

// lineReader reads lines like bufio.ScanLines (a trailing \n and then one \r
// are trimmed) while holding at most max bytes of one line in memory.
type lineReader struct {
	reader *bufio.Reader
	max    int
	err    error
}

func newLineReader(reader io.Reader, max int) *lineReader {
	return &lineReader{reader: bufio.NewReaderSize(reader, 64*1024), max: max}
}

// readLine returns the next line without its terminator. A line longer than
// max bytes is returned max bytes at a time with more set, and the remainder
// comes with the following calls. A line is returned with a nil error even
// when the input ends or fails right after it; the end (io.EOF) or the
// failure is returned by the next call, with an empty line. An empty line
// that has a terminator is a line; the empty read at the end of the input is
// not.
func (l *lineReader) readLine() (line string, more bool, err error) {
	// Content that is already buffered is returned before a saved error.
	if l.err != nil && l.reader.Buffered() == 0 {
		return "", false, l.err
	}
	var buf []byte
	for len(buf) < l.max {
		if _, err := l.reader.Peek(1); err != nil {
			// A saved error is kept: a later EOF must not replace it.
			if l.err == nil {
				l.err = err
			}
			if len(buf) == 0 {
				return "", false, l.err
			}
			return trimCR(buf), false, nil
		}
		available, _ := l.reader.Peek(l.reader.Buffered())
		if limit := l.max - len(buf); len(available) > limit {
			available = available[:limit]
		}
		if i := bytes.IndexByte(available, '\n'); i >= 0 {
			buf = append(buf, available[:i]...)
			_, _ = l.reader.Discard(i + 1)
			return trimCR(buf), false, nil
		}
		buf = append(buf, available...)
		_, _ = l.reader.Discard(len(available))
	}
	// The line filled the whole budget. A terminator right after it (\n, \r\n
	// or a final \r) belongs to this chunk, not to an extra empty line.
	next, err := l.reader.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		// Peek returns what it has read together with the error. Keep the
		// error for after that content has been returned.
		if l.err == nil {
			l.err = err
		}
	}
	switch {
	case len(next) == 0:
		return trimCR(buf), false, nil
	case next[0] == '\n':
		_, _ = l.reader.Discard(1)
		return trimCR(buf), false, nil
	case next[0] == '\r' && (len(next) == 1 || next[1] == '\n'):
		_, _ = l.reader.Discard(len(next))
		return string(buf), false, nil
	}
	return string(buf), true, nil
}

func trimCR(line []byte) string {
	return string(bytes.TrimSuffix(line, []byte("\r")))
}

func (request *Request) buildEvent(input, filePath string, fileSize int64, fileMatches []FileMatch, operatorResult *operators.Result, previous output.InternalEvent) *output.InternalWrappedEvent {
	exprLines := make(map[string][]int)
	exprBytes := make(map[string][]int)
	internalEvent := request.responseToDSLMap("", input, filePath, fileSize)
	maps.Copy(internalEvent, previous)
	for _, fileMatch := range fileMatches {
		exprLines[fileMatch.Expr] = append(exprLines[fileMatch.Expr], fileMatch.Line)
		exprBytes[fileMatch.Expr] = append(exprBytes[fileMatch.Expr], fileMatch.ByteIndex)
	}
	event := eventcreator.CreateEventWithOperatorResults(request, internalEvent, operatorResult)
	// Annotate with line numbers if asked by the user
	if request.options.Options.ShowMatchLine {
		for _, result := range event.Results {
			switch {
			case result.MatcherName != "":
				result.Lines = exprLines[result.MatcherName]
			case result.ExtractorName != "":
				result.Lines = exprLines[result.ExtractorName]
			default:
				for _, extractedResult := range result.ExtractedResults {
					result.Lines = append(result.Lines, exprLines[extractedResult]...)
				}
			}
			result.Lines = sliceutil.Dedupe(result.Lines)
		}
	}
	return event
}

func dumpResponse(event *output.InternalWrappedEvent, requestOptions *protocols.ExecutorOptions, redactor *output.Redactor, filematches []FileMatch, filePath string) {
	cliOptions := requestOptions.Options
	if cliOptions.Debug || cliOptions.DebugResponse {
		for _, fileMatch := range filematches {
			// The snippet is masked before it is hex-dumped or highlighted: a match
			// on the header name makes the highlighter put an escape between the name
			// and its colon, and a binary snippet keeps its bytes in the hex columns,
			// so masking the rendered copy would miss the value in both cases.
			lineContent := redactor.Redact(fileMatch.Raw)
			hexDump := false
			if responsehighlighter.HasBinaryContent(lineContent) {
				hexDump = true
				lineContent = hex.Dump([]byte(lineContent))
			}
			highlightedResponse := responsehighlighter.Highlight(event.OperatorsResult, lineContent, cliOptions.NoColor, hexDump)
			gologger.Debug().Msgf("[%s] Dumped match/extract file snippet for %s at line %d\n\n%s", requestOptions.TemplateID, filePath, fileMatch.Line, highlightedResponse)
		}
	}
}
