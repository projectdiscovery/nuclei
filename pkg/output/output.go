package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/logrusorgru/aurora/v4"
	"github.com/pkg/errors"
	"go.uber.org/multierr"

	"github.com/projectdiscovery/gologger"
	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/internal/colorizer"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/honeypotdetector"
	protocolUtils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/nucleierr"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	unitutils "github.com/projectdiscovery/utils/unit"
	urlutil "github.com/projectdiscovery/utils/url"
)

// ErrHoneypotSuppressed is returned by the output writer when a match result is suppressed
// due to honeypot detection.
var ErrHoneypotSuppressed = stderrors.New("honeypot suppressed result")

// Writer is an interface which writes output to somewhere for nuclei events.
type Writer interface {
	// Close closes the output writer interface
	Close()
	// Colorizer returns the colorizer instance for writer
	Colorizer() *aurora.Aurora
	// Write writes the event to file and/or screen.
	Write(*ResultEvent) error
	// WriteFailure writes the optional failure event for template to file and/or screen.
	WriteFailure(*InternalWrappedEvent) error
	// Request logs a request in the trace log
	Request(templateID, url, requestType string, err error)
	// RequestStatsLog logs a request stats log
	RequestStatsLog(statusCode, response string)
	//  WriteStoreDebugData writes the request/response debug data to file
	WriteStoreDebugData(host, templateID, eventType string, data string)
	// ResultCount returns the total number of results written
	ResultCount() int
}

// StandardWriter is a writer writing output to file and screen for results.
type StandardWriter struct {
	json              bool
	jsonReqResp       bool
	timestamp         bool
	noMetadata        bool
	matcherStatus     bool
	responseSaveSize  int
	honeypotDetector  *honeypotdetector.Detector
	suppressHoneypot  bool
	honeypotThreshold int
	mutex             *sync.Mutex
	aurora            *aurora.Aurora
	outputFile        io.WriteCloser
	traceFile         io.WriteCloser
	errorFile         io.WriteCloser
	severityColors    func(severity.Severity) string
	storeResponse     bool
	storeResponseDir  string
	omitTemplate      bool
	DisableStdout     bool
	// stdout is where screen and JSON records go unless DisableStdout is set.
	// It is a field so a caller, and a test, can supply a sink that fails.
	stdout io.Writer
	// AddNewLinesOutputFile ends each result record with a newline on every
	// sink, the output file included; stdout is the default.
	AddNewLinesOutputFile bool
	KeysToRedact          []string
	// NoRedact skips the default credential keys; KeysToRedact still apply.
	NoRedact bool

	// redactSet caches the compiled credential-redaction regexes so they
	// are not recompiled on every Write call.
	redactPatternsOnce sync.Once
	redactSet          compiledRedaction
	// userRedactSet holds only KeysToRedact, for javascript sources
	userRedactOnce sync.Once
	userRedactSet  compiledRedaction

	// templatePaths remembers where each template lives, so a scan resolves
	// a template's relative path once instead of once per result.
	templatePaths templatePathCache

	// JSONLogRequestHook is a hook that can be used to log request/response
	// when using custom server code with output
	JSONLogRequestHook func(*JSONLogRequest)

	resultCount atomic.Int32

	// writeFailure is the first error a sink returned while a result was being
	// written, kept so a scan cannot report success over an output file it did
	// not finish.
	writeFailure atomic.Pointer[writeFailure]
}

// writeFailure is the first failure to persist a result.
type writeFailure struct {
	err error
}

// errorReporter is implemented by writers that keep the first error they hit
// while persisting a result. A scan reads it when it ends, so a full disk or a
// closed pipe is an error the user sees instead of a warning between results.
type errorReporter interface {
	WriteError() error
}

// flusher is implemented by writers that buffer records. A caller that wants
// every record on disk before the sink closes flushes it first.
type flusher interface {
	Flush() error
}

// recordBufferPool holds the buffers a single record is built in, so the write
// path does not allocate a buffer for every result.
var recordBufferPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

var _ Writer = &StandardWriter{}

var decolorizerRegex = regexp.MustCompile(`\x1B\[[0-9;]*[a-zA-Z]`)

// InternalEvent is an internal output generation structure for nuclei.
type InternalEvent map[string]interface{}

func (ie InternalEvent) Set(k string, v interface{}) {
	ie[k] = v
}

// InternalWrappedEvent is a wrapped event with operators result added to it.
type InternalWrappedEvent struct {
	// Mutex is internal field which is implicitly used
	// to synchronize callback(event) and interactsh polling updates
	// Refer protocols/http.Request.ExecuteWithResults for more details
	sync.RWMutex

	InternalEvent   InternalEvent
	Results         []*ResultEvent
	OperatorsResult *operators.Result
	UsesInteractsh  bool
	// Only applicable if interactsh is used
	// This is used to avoid duplicate successful interactsh events
	InteractshMatched atomic.Bool
	// CatchAll reports whether the response is the page the host serves for
	// any missing path. It probes the host on first call, so it is only asked
	// once a template matched. Nil when calibration is off or does not apply.
	CatchAll func() bool
}

func (iwe *InternalWrappedEvent) CloneShallow() *InternalWrappedEvent {
	return &InternalWrappedEvent{
		InternalEvent:   maps.Clone(iwe.InternalEvent),
		Results:         nil,
		OperatorsResult: nil,
		UsesInteractsh:  iwe.UsesInteractsh,
		CatchAll:        iwe.CatchAll,
	}
}

// IsGlobalMatch reports whether the event comes from a global matcher. The
// event can be registered with interactsh, which updates InternalEvent under
// the event lock, so the lookup takes the read lock.
func (iwe *InternalWrappedEvent) IsGlobalMatch() bool {
	iwe.RLock()
	defer iwe.RUnlock()

	isGlobal, _ := iwe.InternalEvent["global-matchers"].(bool)
	return isGlobal
}

func (iwe *InternalWrappedEvent) HasOperatorResult() bool {
	iwe.RLock()
	defer iwe.RUnlock()

	return iwe.OperatorsResult != nil
}

func (iwe *InternalWrappedEvent) HasResults() bool {
	iwe.RLock()
	defer iwe.RUnlock()

	return len(iwe.Results) > 0
}

func (iwe *InternalWrappedEvent) SetOperatorResult(operatorResult *operators.Result) {
	iwe.Lock()
	defer iwe.Unlock()

	iwe.OperatorsResult = operatorResult
}

// ResultEvent is a wrapped result event for a single nuclei output.
type ResultEvent struct {
	// Template is the relative filename for the template
	Template string `json:"template,omitempty"`
	// TemplateURL is the URL of the template for the result inside the nuclei
	// templates repository if it belongs to the repository.
	TemplateURL string `json:"template-url,omitempty"`
	// TemplateID is the ID of the template for the result.
	TemplateID string `json:"template-id"`
	// TemplatePath is the path of template
	TemplatePath string `json:"template-path,omitempty"`
	// TemplateEncoded is the base64 encoded template
	TemplateEncoded string `json:"template-encoded,omitempty"`
	// Info contains information block of the template for the result.
	Info model.Info `json:"info,inline"`
	// MatcherName is the name of the matcher matched if any.
	MatcherName string `json:"matcher-name,omitempty"`
	// ExtractorName is the name of the extractor matched if any.
	ExtractorName string `json:"extractor-name,omitempty"`
	// LLM records the model verdict behind this finding, present only when an
	// llm matcher produced it. An llm verdict is not reproducible the way a
	// pattern match is, so the finding carries what it takes to audit it.
	LLM *matchers.LLMAudit `json:"llm,omitempty"`
	// Type is the type of the result event.
	Type string `json:"type"`
	// Host is the host input on which match was found.
	Host string `json:"host,omitempty"`
	// Port is port of the host input on which match was found (if applicable).
	Port string `json:"port,omitempty"`
	// Scheme is the scheme of the host input on which match was found (if applicable).
	Scheme string `json:"scheme,omitempty"`
	// URL is the Base URL of the host input on which match was found (if applicable).
	URL string `json:"url,omitempty"`
	// Path is the path input on which match was found.
	Path string `json:"path,omitempty"`
	// Matched contains the matched input in its transformed form.
	Matched string `json:"matched-at,omitempty"`
	// ExtractedResults contains the extraction result from the inputs.
	ExtractedResults []string `json:"extracted-results,omitempty"`
	// Request is the optional, dumped request for the match.
	Request string `json:"request,omitempty"`
	// Response is the optional, dumped response for the match.
	Response string `json:"response,omitempty"`
	// Metadata contains any optional metadata for the event
	Metadata map[string]interface{} `json:"meta,omitempty"`
	// IP is the IP address for the found result event.
	IP string `json:"ip,omitempty"`
	// Timestamp is the time the result was found at.
	Timestamp time.Time `json:"timestamp"`
	// Interaction is the full details of interactsh interaction.
	Interaction *interactshTypes.Interaction `json:"interaction,omitempty"`
	// CURLCommand is an optional curl command to reproduce the request
	// Only applicable if the report is for HTTP.
	CURLCommand string `json:"curl-command,omitempty"`
	// MatcherStatus is the status of the match
	MatcherStatus bool `json:"matcher-status"`
	// Lines is the line count for the specified match
	Lines []int `json:"matched-line,omitempty"`
	// GlobalMatchers identifies whether the matches was detected in the response
	// of another template's result event
	GlobalMatchers bool `json:"global-matchers,omitempty"`

	// IssueTrackers is the metadata for issue trackers
	IssueTrackers map[string]IssueTrackerMetadata `json:"issue_trackers,omitempty"`
	// ReqURLPattern when enabled contains base URL pattern that was used to generate the request
	// must be enabled by setting protocols.ExecuterOptions.ExportReqURLPattern to true
	ReqURLPattern string `json:"req_url_pattern,omitempty"`

	// Fields related to HTTP Fuzzing functionality of nuclei.
	// The output contains additional fields when the result is
	// for a fuzzing template.
	IsFuzzingResult  bool   `json:"is_fuzzing_result,omitempty"`
	FuzzingMethod    string `json:"fuzzing_method,omitempty"`
	FuzzingParameter string `json:"fuzzing_parameter,omitempty"`
	FuzzingPosition  string `json:"fuzzing_position,omitempty"`
	AnalyzerDetails  string `json:"analyzer_details,omitempty"`

	FileToIndexPosition map[string]int `json:"-"`
	TemplateVerifier    string         `json:"-"`
	Error               string         `json:"error,omitempty"`
	// TemplateInfo is the info as the template wrote it, kept only when
	// placeholders changed the text. The changed fields can carry response data,
	// so they are redacted like the raw request and response. It is bookkeeping,
	// so no exporter writes it; mongo serializes with bson tags, not json ones.
	TemplateInfo *model.Info `json:"-" bson:"-"`
}

// MarshalJSON encodes the event with every map nested in Metadata keyed by
// strings. Metadata can hold javascript args decoded from template YAML, and a
// .nan or .inf there decodes to a float the encoder rejects, so those become
// text instead of failing the whole result.
//
// Info.Metadata is left alone here: Info.MarshalJSON runs the same conversion,
// and going through it keeps the key-collision check instead of collapsing 1
// and 1.0 before it is reached.
func (r ResultEvent) MarshalJSON() ([]byte, error) {
	// resultEvent has the fields of ResultEvent but not this method, so marshaling it does not recurse.
	type resultEvent ResultEvent
	encoded := resultEvent(r)
	metadata, err := types.ToJSONMap(r.Metadata)
	if err != nil {
		return nil, err
	}
	encoded.Metadata = metadata
	return json.Marshal(encoded)
}

type IssueTrackerMetadata struct {
	// IssueID is the ID of the issue created
	IssueID string `json:"id,omitempty"`
	// IssueURL is the URL of the issue created
	IssueURL string `json:"url,omitempty"`
}

// NewStandardWriter creates a new output writer based on user configurations
func NewStandardWriter(options *types.Options) (*StandardWriter, error) {
	resumeBool := options.Resume != ""

	auroraColorizer := aurora.New(aurora.WithColors(!options.NoColor))

	var outputFile io.WriteCloser
	if options.Output != "" {
		output, err := newFileOutputWriter(options.Output, resumeBool)
		if err != nil {
			return nil, errors.Wrap(err, "could not create output file")
		}
		outputFile = output
	}
	var traceOutput io.WriteCloser
	if options.TraceLogFile != "" {
		output, err := newFileOutputWriter(options.TraceLogFile, resumeBool)
		if err != nil {
			return nil, errors.Wrap(err, "could not create output file")
		}
		traceOutput = output
	}
	var errorOutput io.WriteCloser
	if options.ErrorLogFile != "" {
		output, err := newFileOutputWriter(options.ErrorLogFile, resumeBool)
		if err != nil {
			return nil, errors.Wrap(err, "could not create error file")
		}
		errorOutput = output
	}
	// Try to create output folder if it doesn't exist
	if options.StoreResponse && !fileutil.FolderExists(options.StoreResponseDir) {
		if err := fileutil.CreateFolder(options.StoreResponseDir); err != nil {
			gologger.Fatal().Msgf("Could not create output directory '%s': %s\n", options.StoreResponseDir, err)
		}
	}

	writer := &StandardWriter{
		json:              options.JSONL,
		jsonReqResp:       !options.OmitRawRequests,
		noMetadata:        options.NoMeta,
		matcherStatus:     options.MatcherStatus,
		responseSaveSize:  options.ResponseSaveSize,
		timestamp:         options.Timestamp,
		suppressHoneypot:  options.SuppressHoneypotResults,
		honeypotThreshold: options.HoneypotThreshold,
		aurora:            auroraColorizer,
		stdout:            os.Stdout,
		mutex:             &sync.Mutex{},
		outputFile:        outputFile,
		traceFile:         traceOutput,
		errorFile:         errorOutput,
		severityColors:    colorizer.New(auroraColorizer),
		storeResponse:     options.StoreResponse,
		storeResponseDir:  options.StoreResponseDir,
		omitTemplate:      options.OmitTemplate,
		KeysToRedact:      options.Redact,
		NoRedact:          options.NoRedact,
		// Every record ends with one separator, whoever the sink is: the file
		// sink writes the bytes it is given and adds none of its own.
		AddNewLinesOutputFile: true,
	}

	if v := os.Getenv("DISABLE_STDOUT"); v == "true" || v == "1" {
		writer.DisableStdout = true
	}

	return writer, nil
}

// SetHoneypotDetector attaches an initialized honeypot detector to the writer.
func (w *StandardWriter) SetHoneypotDetector(detector *honeypotdetector.Detector) {
	w.honeypotDetector = detector
	if detector != nil {
		w.honeypotThreshold = detector.Threshold()
	}
}

func (w *StandardWriter) ResultCount() int {
	return int(w.resultCount.Load())
}

// Write writes the event to file and/or screen.
func (w *StandardWriter) Write(event *ResultEvent) error {
	if event.Error != "" && !w.matcherStatus {
		return nil
	}

	// Honeypot detection is performed only for successful matches.
	if event.MatcherStatus && w.honeypotDetector != nil {
		hostKey := event.URL
		if hostKey == "" && event.Host != "" {
			hostKey = event.Host
			if event.Port != "" {
				hostKey = net.JoinHostPort(event.Host, event.Port)
			}
		}

		if hostKey != "" {
			justFlagged := w.honeypotDetector.RecordMatch(hostKey, event.TemplateID)
			if justFlagged {
				normalized := honeypotdetector.NormalizeHostKey(hostKey)
				gologger.Warning().Msgf("Potential honeypot detected: %s (matched %d distinct templates)", normalized, w.honeypotThreshold)
			}

			if w.suppressHoneypot && w.honeypotDetector.IsFlagged(hostKey) {
				return ErrHoneypotSuppressed
			}
		}
	}

	// Enrich the result event with extra metadata on the template-path and url.
	if event.TemplatePath != "" {
		event.Template, event.TemplateURL = w.templatePathURL(types.ToString(event.TemplatePath), types.ToString(event.TemplateID), types.ToString(event.TemplateVerifier))
	}

	// redact the default credential-bearing keys in addition to any
	// user-supplied -redact keys. patterns are compiled once and cached to
	// avoid recompiling regexes on every event in the write hot path.
	patterns := w.redactionPatterns()
	// a javascript result's request is the template's own script, not
	// traffic: the default keys only corrupt the shown code (e.g. a variable
	// named cookie), so only keys the user asked to redact apply to it
	if event.Type != "javascript" {
		event.Request = redactWithSet(event.Request, patterns)
	} else {
		event.Request = redactWithSet(event.Request, w.userRedactionPatterns())
	}
	event.Response = redactWithSet(event.Response, patterns)
	event.CURLCommand = redactWithSet(event.CURLCommand, patterns)
	event.Matched = redactWithSet(event.Matched, patterns)
	for _, field := range event.Info.FilledFields(event.TemplateInfo) {
		*field.Value = redactWithSet(*field.Value, patterns)
	}
	if w.responseSaveSize > 0 && len(event.Response) > w.responseSaveSize && event.Type == "http" {
		event.Response = TruncateResponse(event.Response, w.responseSaveSize)
	}

	event.Timestamp = time.Now()

	// A JSON record is the marshaled event, which is already a buffer of its
	// own; the screen form is built in a pooled buffer so a scan does not
	// allocate one per result.
	var record []byte
	if w.json {
		data, err := w.formatJSON(event)
		if err != nil {
			err = errors.Wrap(err, "could not format output")
			w.recordFailure(err)
			return err
		}
		record = data
	} else {
		buffer := w.recordBuffer()
		defer w.putRecordBuffer(buffer)
		w.formatScreenTo(buffer, event)
		record = buffer.Bytes()
	}
	if len(record) == 0 {
		return nil
	}
	// The separator is the writer's, not the sink's: the file sink writes the
	// bytes it is given, so a trace log, a screen line and a JSON record all
	// end the same way whichever sink they reach.
	separator := w.recordSeparator()

	w.mutex.Lock()
	defer w.mutex.Unlock()

	// A failing sink must not cost the record its other sinks: stdout being
	// full says nothing about the output file.
	var writeErrs []error
	wrote := false
	if !w.DisableStdout {
		if err := writeRecord(w.stdoutWriter(), record, separator); err != nil {
			writeErrs = append(writeErrs, err)
		} else {
			wrote = true
		}
	}

	if w.outputFile != nil {
		data := record
		if !w.json {
			data = decolorizerRegex.ReplaceAll(data, nil)
		}
		if err := writeRecord(w.outputFile, data, separator); err != nil {
			writeErrs = append(writeErrs, err)
		} else {
			wrote = true
		}
	}
	if len(writeErrs) > 0 {
		// The write error is reported even when another sink kept the record,
		// and the result counts when any sink wrote it.
		err := multierr.Combine(writeErrs...)
		w.recordFailure(err)
		if wrote {
			w.resultCount.Add(1)
		}
		return err
	}
	w.resultCount.Add(1)
	return nil
}

// newlineSeparator ends a result record. It is shared, so a record does not
// allocate its separator.
var newlineSeparator = []byte{'\n'}

// recordSeparator returns the bytes written after each result record.
func (w *StandardWriter) recordSeparator() []byte {
	if w.AddNewLinesOutputFile {
		return newlineSeparator
	}
	return nil
}

// stdoutWriter returns the sink for records written to stdout.
func (w *StandardWriter) stdoutWriter() io.Writer {
	if w.stdout != nil {
		return w.stdout
	}
	return os.Stdout
}

// recordBuffer returns a reusable buffer for one record.
func (w *StandardWriter) recordBuffer() *bytes.Buffer {
	buffer := recordBufferPool.Get().(*bytes.Buffer)
	buffer.Reset()
	return buffer
}

// putRecordBuffer returns a record buffer to the pool. A buffer that grew past
// maxPooledRecordBytes is dropped: one huge response must not pin its memory
// for the rest of the scan.
func (w *StandardWriter) putRecordBuffer(buffer *bytes.Buffer) {
	if buffer.Cap() > maxPooledRecordBytes {
		return
	}
	buffer.Reset()
	recordBufferPool.Put(buffer)
}

// maxPooledRecordBytes is the largest record buffer the pool keeps.
const maxPooledRecordBytes = 1 << 20

func (w *StandardWriter) recordFailure(err error) {
	if err == nil {
		return
	}
	w.writeFailure.CompareAndSwap(nil, &writeFailure{err: err})
}

// WriteError returns the first error that stopped a result from being written,
// or nil when every record reached its sinks.
func (w *StandardWriter) WriteError() error {
	if failure := w.writeFailure.Load(); failure != nil {
		return failure.err
	}
	return nil
}

// Flush writes any buffered records to their sinks. A scan flushes before it
// reports how it ended, so the last records are on disk when the count is
// printed and a flush error is still reported.
func (w *StandardWriter) Flush() error {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.flushSinks()
}

// flushSinks flushes every buffered sink. The caller holds w.mutex so a flush
// cannot run between a record and its separator.
func (w *StandardWriter) flushSinks() error {
	var errs []error
	for _, sink := range []io.Writer{w.outputFile, w.traceFile, w.errorFile} {
		buffer, ok := sink.(flusher)
		if !ok {
			continue
		}
		if err := buffer.Flush(); err != nil {
			wrapped := errors.Wrap(err, "could not flush output")
			w.recordFailure(wrapped)
			errs = append(errs, wrapped)
		}
	}
	return multierr.Combine(errs...)
}

// defaultRedactKeys are header and parameter names that are redacted from
// output regardless of the -redact flag, unless -no-redact is set.
var defaultRedactKeys = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
}

// cookieHeaderValue is the value of one Cookie or Set-Cookie header, stopping
// at a quote so a curl -H 'Cookie: ...' does not swallow the rest of the line.
var cookieHeaderValue = regexp.MustCompile(`(?i)((?:Cookie|Set-Cookie)\s*:\s*)([^"'\r\n]*)`)

// compiledRedaction holds the three shapes a key can take. A header value is
// masked to the end of the line. Inside a cookie header, key=value stops at
// the next cookie delimiter so neighbouring cookies stay. A query value keeps
// an embedded ';' and runs to '&', a quote, or whitespace.
type compiledRedaction struct {
	headers []*regexp.Regexp
	cookies []*regexp.Regexp
	queries []*regexp.Regexp
	// keysLower is the lowercase form of each key, parallel to the three
	// pattern slices, for the literal-presence fast path in redactWithSet.
	keysLower []string
	// keysBytes is keysLower as bytes, so the fast path can search a
	// lowercased buffer without converting a string per key per result.
	keysBytes [][]byte
}

func (c compiledRedaction) empty() bool {
	return len(c.headers) == 0 && len(c.cookies) == 0 && len(c.queries) == 0
}

// compileRedactPatterns builds the credential-redaction regexes for the given keys.
func compileRedactPatterns(keys []string) compiledRedaction {
	var set compiledRedaction
	for _, key := range keys {
		quoted := regexp.QuoteMeta(key)
		set.headers = append(set.headers, regexp.MustCompile(fmt.Sprintf(`(?i)(%s\s*:\s*["']?)([^"'&\r\n]+)(["'\r\n]|$)`, quoted)))
		set.cookies = append(set.cookies, regexp.MustCompile(fmt.Sprintf(`(?i)(%s\s*=\s*["']?)([^"'&\r\n\s]*?)(;\s*[\w.-]+(?:=|;|\r|\n|$)|["'&\r\n\s]|$)`, quoted)))
		set.queries = append(set.queries, regexp.MustCompile(fmt.Sprintf(`(?i)(%s\s*=\s*["']?)([^"'&\r\n\s]*)(["'&\r\n\s]|$)`, quoted)))
		set.keysLower = append(set.keysLower, strings.ToLower(key))
		set.keysBytes = append(set.keysBytes, []byte(strings.ToLower(key)))
	}
	return set
}

// redactionPatterns returns the cached redaction set for this writer (default
// keys unless -no-redact is set, plus any user-supplied -redact keys).
func (w *StandardWriter) redactionPatterns() compiledRedaction {
	w.redactPatternsOnce.Do(func() {
		keys := make([]string, 0, len(defaultRedactKeys)+len(w.KeysToRedact))
		if !w.NoRedact {
			keys = append(keys, defaultRedactKeys...)
		}
		keys = append(keys, w.KeysToRedact...)
		w.redactSet = compileRedactPatterns(keys)
	})
	return w.redactSet
}

// userRedactionPatterns returns the compiled KeysToRedact alone.
func (w *StandardWriter) userRedactionPatterns() compiledRedaction {
	w.userRedactOnce.Do(func() {
		w.userRedactSet = compileRedactPatterns(w.KeysToRedact)
	})
	return w.userRedactSet
}

func redactKeys(data string, keys []string) string {
	return redactWithSet(data, compileRedactPatterns(keys))
}

func redactWithSet(data string, set compiledRedaction) string {
	if data == "" || set.empty() {
		return data
	}
	// Fast path: every redaction match begins with the key's literal text, so
	// a key whose lowercase form is absent from the lowercased data can never
	// match, and its regexes do not have to scan at all. One lowercase pass
	// plus a strings.Contains per key runs at memcpy speed, while each
	// case-insensitive regex pass costs ~3ms per 60KB of response, so a
	// response without credential-shaped text — nearly all of them — skips
	// essentially all redaction work. Lowercasing is not full case folding:
	// some non-ASCII letters share a fold class without sharing a lowercase
	// form (final sigma ς vs σ, long s ſ vs 's', and others), so keys with
	// non-ASCII characters always run their regexes. Among ASCII letters only
	// 's' has such a partner (ſ), so an ASCII key containing 's' is treated as
	// present whenever ſ appears in the data.

	// The presence flags live on the stack for the handful of default keys a
	// writer normally carries, so a result that needs no redaction allocates
	// nothing at all to find that out. A writer with more -redact keys than
	// that allocates them instead; the stack array is only sliced when the
	// count fits inside it.
	var stackFlags [32]bool
	var present []bool
	if len(set.keysLower) <= len(stackFlags) {
		present = stackFlags[:len(set.keysLower)]
	} else {
		present = make([]bool, len(set.keysLower))
	}
	if !set.markPresent(data, present) {
		return data
	}
	data = applyRedact(data, filterPresent(set.headers, present))
	if cookiePatterns := filterPresent(set.cookies, present); len(cookiePatterns) > 0 {
		data = cookieHeaderValue.ReplaceAllStringFunc(data, func(match string) string {
			parts := cookieHeaderValue.FindStringSubmatch(match)
			if len(parts) != 3 {
				return match
			}
			return parts[1] + applyRedact(parts[2], cookiePatterns)
		})
	}
	return redactOutsideCookieValues(data, filterPresent(set.queries, present))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// filterPresent drops the patterns whose keys the fast path proved absent.
func filterPresent(patterns []*regexp.Regexp, present []bool) []*regexp.Regexp {
	var out []*regexp.Regexp
	for i, pattern := range patterns {
		if present[i] {
			out = append(out, pattern)
		}
	}
	return out
}

func redactOutsideCookieValues(data string, patterns []*regexp.Regexp) string {
	if len(patterns) == 0 {
		return data
	}
	locs := cookieHeaderValue.FindAllStringSubmatchIndex(data, -1)
	if len(locs) == 0 {
		return applyRedact(data, patterns)
	}
	var b strings.Builder
	prev := 0
	for _, loc := range locs {
		valueStart, valueEnd := loc[4], loc[5]
		b.WriteString(applyRedact(data[prev:valueStart], patterns))
		b.WriteString(data[valueStart:valueEnd])
		prev = valueEnd
	}
	b.WriteString(applyRedact(data[prev:], patterns))
	return b.String()
}

func applyRedact(data string, patterns []*regexp.Regexp) string {
	for _, pattern := range patterns {
		data = pattern.ReplaceAllString(data, `$1***$3`)
	}
	return data
}

// JSONLogRequest is a trace/error log request written to file
type JSONLogRequest struct {
	Template  string      `json:"template"`
	Type      string      `json:"type"`
	Input     string      `json:"input"`
	Timestamp *time.Time  `json:"timestamp,omitempty"`
	Address   string      `json:"address"`
	Error     string      `json:"error"`
	Kind      string      `json:"kind,omitempty"`
	Attrs     interface{} `json:"attrs,omitempty"`
}

// Request writes a log the requests trace log
func (w *StandardWriter) Request(templatePath, input, requestType string, requestErr error) {
	if w.traceFile == nil && w.errorFile == nil && w.JSONLogRequestHook == nil {
		return
	}

	request := getJSONLogRequestFromError(templatePath, input, requestType, requestErr)
	if w.timestamp {
		ts := time.Now()
		request.Timestamp = &ts
	}
	data, err := json.Marshal(request)
	if err != nil {
		return
	}

	if w.JSONLogRequestHook != nil {
		w.JSONLogRequestHook(request)
	}

	if w.traceFile != nil {
		_ = writeLine(w.traceFile, data)
	}

	if requestErr != nil && w.errorFile != nil {
		_ = writeLine(w.errorFile, data)
	}
}

// writeRecord writes one result record and then its separator. The file sink
// adds no separator of its own, so every sink receives the same line.
func writeRecord(sink io.Writer, data, separator []byte) error {
	if _, err := sink.Write(data); err != nil {
		return err
	}
	if len(separator) == 0 {
		return nil
	}
	_, err := sink.Write(separator)
	return err
}

// writeLine writes one record and its separator in a single write. Trace and
// error logs are written by concurrent requests without a lock around the pair,
// so two writes could interleave two records into one line.
func writeLine(sink io.Writer, data []byte) error {
	line := make([]byte, 0, len(data)+1)
	line = append(line, data...)
	line = append(line, '\n')
	_, err := sink.Write(line)
	return err
}

func getJSONLogRequestFromError(templatePath, input, requestType string, requestErr error) *JSONLogRequest {
	request := &JSONLogRequest{
		Template: templatePath,
		Input:    input,
		Type:     requestType,
	}

	parsed, _ := urlutil.ParseAbsoluteURL(input, false)
	if parsed != nil {
		request.Address = parsed.Hostname()
		port := parsed.Port()
		if port == "" {
			switch parsed.Scheme {
			case urlutil.HTTP:
				port = "80"
			case urlutil.HTTPS:
				port = "443"
			}
		}
		if port != "" {
			if strings.Contains(request.Address, ":") {
				request.Address = "[" + request.Address + "]"
			}
			request.Address += ":" + port
		}
	}
	errX := errkit.FromError(requestErr)
	if errX == nil {
		request.Error = "none"
	} else {
		request.Kind = errkit.ErrKindUnknown.String()
		var cause error
		if len(errX.Errors()) > 1 {
			cause = errX.Errors()[0]
		}
		if cause == nil {
			cause = errX
		}
		cause = tryParseCause(cause)
		request.Error = cause.Error()
		request.Kind = errkit.GetErrorKind(requestErr, nucleierr.ErrTemplateLogic).String()
		if len(errX.Attrs()) > 0 {
			request.Attrs = slog.GroupValue(errX.Attrs()...)
		}
	}
	// check if address slog attr is available in error if set use it
	if val := errkit.GetAttrValue(requestErr, "address"); val.Any() != nil {
		request.Address = val.String()
	}
	return request
}

// Colorizer returns the colorizer instance for writer
func (w *StandardWriter) Colorizer() *aurora.Aurora {
	return w.aurora
}

// Close closes the output writing interface. It flushes first, so records
// still buffered when a scan ends are written, and it records the first error
// of a flush or close so the scan can report that its output is incomplete.
// It holds the write lock so a close cannot land between a record and its
// separator and leave a torn last line.
func (w *StandardWriter) Close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	_ = w.flushSinks()

	for _, sink := range []io.Closer{w.outputFile, w.traceFile, w.errorFile} {
		if sink == nil {
			continue
		}
		if err := sink.Close(); err != nil {
			w.recordFailure(errors.Wrap(err, "could not close output"))
		}
	}
}

// WriteFailure writes the failure event for template to file and/or screen.
func (w *StandardWriter) WriteFailure(wrappedEvent *InternalWrappedEvent) error {
	if !w.matcherStatus {
		return nil
	}
	if len(wrappedEvent.Results) > 0 {
		errs := []error{}
		for _, result := range wrappedEvent.Results {
			result.MatcherStatus = false // just in case
			if err := w.Write(result); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return multierr.Combine(errs...)
		}
		return nil
	}
	// if no results were found, manually create a failure event
	event := wrappedEvent.InternalEvent

	templatePath, templateURL := w.templatePathURL(types.ToString(event["template-path"]), types.ToString(event["template-id"]), types.ToString(event["template-verifier"]))
	var templateInfo model.Info
	if event["template-info"] != nil {
		templateInfo = event["template-info"].(model.Info)
	}
	fields := protocolUtils.GetJsonFieldsFromURL(types.ToString(event["host"]))
	// -rss limits the saved response of an http failure, as truncateResponse
	// does for an http match
	response := types.ToString(event["response"])
	if w.responseSaveSize > 0 && len(response) > w.responseSaveSize && types.ToString(event["type"]) == "http" {
		response = TruncateResponse(response, w.responseSaveSize)
	}
	if types.ToString(event["ip"]) != "" {
		fields.Ip = types.ToString(event["ip"])
	}
	if types.ToString(event["path"]) != "" {
		fields.Path = types.ToString(event["path"])
	}

	data := &ResultEvent{
		Template:         templatePath,
		TemplateURL:      templateURL,
		TemplateID:       types.ToString(event["template-id"]),
		TemplatePath:     types.ToString(event["template-path"]),
		TemplateVerifier: types.ToString(event["template-verifier"]),
		Info:             templateInfo,
		Type:             types.ToString(event["type"]),
		Host:             fields.Host,
		Path:             fields.Path,
		Port:             fields.Port,
		Scheme:           fields.Scheme,
		URL:              fields.URL,
		IP:               fields.Ip,
		Request:          types.ToString(event["request"]),
		Response:         response,
		MatcherStatus:    false,
		Timestamp:        time.Now(),
		//FIXME: this is workaround to encode the template when no results were found
		TemplateEncoded: w.encodeTemplate(types.ToString(event["template-path"])),
		Error:           types.ToString(event["error"]),
	}
	return w.Write(data)
}

var maxTemplateFileSizeForEncoding = unitutils.Mega

func (w *StandardWriter) encodeTemplate(templatePath string) string {
	data, err := os.ReadFile(templatePath)
	if err == nil && !w.omitTemplate && len(data) <= maxTemplateFileSizeForEncoding && config.DefaultConfig.IsCustomTemplate(templatePath) {
		return base64.StdEncoding.EncodeToString(data)
	}
	return ""
}

// TruncateResponse slices response to limit, or returns it whole when limit is
// not positive. If limit lands inside a multi-byte UTF-8 code point in a valid
// text response, it backs up so JSON serialization does not replace incomplete
// bytes with U+FFFD. For binary responses, it retains the byte limit.
func TruncateResponse(response string, limit int) string {
	if limit <= 0 || len(response) <= limit {
		return response
	}
	if !utf8.RuneStart(response[limit]) {
		for start := limit - 1; start >= 0 && start >= limit-3; start-- {
			if utf8.RuneStart(response[start]) {
				// an invalid byte has size 1, so it never reaches past limit
				if _, size := utf8.DecodeRuneInString(response[start:]); start+size > limit {
					return response[:start]
				}
				break
			}
		}
	}
	return response[:limit]
}

// maxStoredNameBytes bounds the readable part of a stored response file name.
// The name sits under a protocol subfolder inside the store directory, so it
// stays well inside the 255-byte limit of one path element.
const maxStoredNameBytes = 120

// unsafeFileNameChars cannot appear in a file name on every platform the CLI
// ships for. They are replaced on all of them, so a scan writes the same layout
// wherever it ran.
const unsafeFileNameChars = `/\:*?"<>|`

// sanitizeFileName turns a host and a template id into one path element.
//
// A dot and a dash are kept: foo-bar.example.com and foo.bar.example.com are
// two hosts, and folding both to foo_bar_example_com put the responses of one
// into the file of the other. A character a file name cannot hold becomes an
// underscore, and a name that is too long is cut on a character boundary and
// marked with a digest of the whole input, so two long names that share a
// prefix stay apart.
func sanitizeFileName(fileName string) string {
	original := fileName
	fileName = strings.TrimPrefix(fileName, "https://")
	fileName = strings.TrimPrefix(fileName, "http://")

	var builder strings.Builder
	builder.Grow(len(fileName))
	replaced := false
	for _, char := range fileName {
		if char < 0x20 || char == 0x7f || strings.ContainsRune(unsafeFileNameChars, char) {
			builder.WriteRune('_')
			replaced = true
			continue
		}
		builder.WriteRune(char)
	}

	name := strings.Trim(builder.String(), ". ")
	if name == "" {
		return "host_" + shortDigest(original)
	}
	// A name that had characters replaced carries a digest of the name it came
	// from: example.com:8080 and example.com_8080 are two hosts, and replacing
	// the colon with an underscore would otherwise write the responses of both
	// into one file. A name that needed no replacement keeps its plain,
	// readable form.
	if len(name) > maxStoredNameBytes {
		cut := maxStoredNameBytes
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		return name[:cut] + "_" + shortDigest(original)
	}
	if replaced {
		return name + "_" + shortDigest(original)
	}
	return name
}

// shortDigest returns eight hexadecimal characters of the sha256 of value.
func shortDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:4])
}
func (w *StandardWriter) WriteStoreDebugData(host, templateID, eventType string, data string) {
	if w.storeResponse {
		// the name is bounded and marked by sanitizeFileName: cutting the
		// host and the id here split multi-byte characters and could not
		// keep two long names apart
		filename := sanitizeFileName(fmt.Sprintf("%s_%s", host, templateID))
		subFolder := filepath.Join(w.storeResponseDir, sanitizeFileName(eventType))
		if !fileutil.FolderExists(subFolder) {
			_ = fileutil.CreateFolder(subFolder)
		}
		filename = filepath.Join(subFolder, fmt.Sprintf("%s.txt", filename))
		f, err := os.OpenFile(filename, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
		if err != nil {
			gologger.Error().Msgf("Could not open debug output file: %s", err)
			return
		}
		_, _ = fmt.Fprintln(f, data)
		_ = f.Close()
	}
}

// tryParseCause tries to parse the cause of given error
// this is legacy support due to use of errorutil in existing libraries
// but this should not be required once all libraries are updated
func tryParseCause(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "ReadStatusLine:") {
		// last index is actual error (from rawhttp)
		parts := strings.Split(msg, ":")
		return errkit.New(strings.TrimSpace(parts[len(parts)-1]))
	}
	if strings.Contains(msg, "read ") {
		// same here
		parts := strings.Split(msg, ":")
		return errkit.New(strings.TrimSpace(parts[len(parts)-1]))
	}
	return err
}

func (w *StandardWriter) RequestStatsLog(statusCode, response string) {}
