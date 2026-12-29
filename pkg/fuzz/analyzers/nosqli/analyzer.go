// Package nosqli implements an error-based NoSQL injection analyzer for the
// fuzzer.
//
// It appends a token that breaks the syntax of a query written in a NoSQL query
// language - a quote, a backslash, an operator object - and reports a hit when
// the response carries an error only a query engine emits, and only after the
// token was sent. Two requests guard the match: the original value, and the
// original value with a harmless suffix. A page that shows an engine error
// before any probe was sent, or shows one for a value that breaks nothing, says
// nothing about this request.
//
// Detection is in-band: the evidence is read from the response. Blind and
// out-of-band paths are not covered, and neither is a query engine that reports
// a broken query with a status code alone.
package nosqli

import (
	"regexp"
	"strconv"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
)

const analyzerName = "nosqli"

// Analyzer implements the analyzers.Analyzer interface for NoSQL injection.
type Analyzer struct{}

var _ analyzers.Analyzer = &Analyzer{}

func init() {
	analyzers.RegisterAnalyzer(analyzerName, &Analyzer{})
}

// Name returns the name of the analyzer.
func (a *Analyzer) Name() string {
	return analyzerName
}

// ApplyInitialTransformation applies the payload transformations to the data.
func (a *Analyzer) ApplyInitialTransformation(data string, params map[string]interface{}) string {
	return analyzers.ApplyPayloadTransformations(data)
}

// breakingPayloads are tokens that end a value early or start a new clause. A
// query engine builds its query out of the value, so one of these turns a
// document that parses into one that does not, and the engine names what it
// could not parse.
//
// An operator is not one of them: appended to the original value it stays plain
// text. A form or query sends q=value[$ne]=1, which decodes to the string
// "value[$ne]=1", and a JSON encoder escapes {"$ne":null} into a string. Where a
// value does reach an operator position, as a concatenated JSON string or a
// numeric $where does, the quote above already broke the query, so the operator
// payloads cost a request each and add no detection. An OR-based payload such as
// '||'1'=='1 is left out for a different reason: the loop stops at the first
// engine error, so it runs only where the quote produced none, it cannot raise an
// error the quote did not, and on a delete or update endpoint it matches every
// document.
var breakingPayloads = []string{
	"'",
	"\"",
	"\\",
	"';",
	"'\"",
}

// controlSuffix is appended to the original value for the control request, and
// it has to break the string contexts the payloads break, or the control would
// pass while every probe errored. It carries letters for that, so a value that
// lands in a numeric context, as "this.id == " + id does, is a syntax error once
// they are appended, and that endpoint stops at the control guard without being
// probed. A numeric suffix would keep the numeric context, but then a type error
// such as "ERR value is not an integer" passes the control and a probe that
// changed nothing reads as an injection.
const controlSuffix = "zzqnosqliprobe"

// engineError pairs a query engine with a pattern that matches one of its
// error strings. Each pattern names the engine or one of its own identifiers:
// a product name in prose is not a match, and neither is an error a web
// framework prints for its own reasons.
type engineError struct {
	Engine string
	Regex  *regexp.Regexp
}

// duplicateKey matches a unique-index conflict, which is a write that collided
// with a stored row rather than a query the engine could not parse. The token
// alone is not enough: a parse error echoes the value it was given, and that
// value can carry the token.
var duplicateKey = regexp.MustCompile(`(?is)\bE11000\b.{0,120}?duplicate key|duplicate key.{0,120}?\bE11000\b`)

var engineErrors = []engineError{
	{"MongoDB", regexp.MustCompile(`(?i)\bMongoParseError\b`)},
	// The driver names alone also cover write, constraint and timeout failures,
	// so they count only beside a message about a query that did not parse, in
	// either order.
	{"MongoDB", regexp.MustCompile(`(?is)\bMongo(Server)?Error\b.{0,400}?(SyntaxError|Regular expression is invalid)|(SyntaxError|Regular expression is invalid).{0,400}?\bMongo(Server)?Error\b`)},
	{"MongoDB", regexp.MustCompile(`(?i)\bBSON(Type|Object)?Error\b`)},
	{"MongoDB", regexp.MustCompile(`(?i)Cast to ObjectId failed for value`)},
	{"MongoDB", regexp.MustCompile(`(?i)unknown (top level )?operator: \$`)},
	// The Java command and query exceptions also carry validation, timeout and
	// authorization failures, so they count only with a parse error code
	// (BadValue, FailedToParse, JSInterpreterFailure, invalid regex) or a syntax
	// or regular expression message.
	{"MongoDB", regexp.MustCompile(`(?is)com\.mongodb\.Mongo(Command|Query)Exception.{0,400}?(error( code)? (2|9|139|51091)\b|SyntaxError|Regular expression is invalid)|(error( code)? (2|9|139|51091)\b|SyntaxError|Regular expression is invalid).{0,400}?com\.mongodb\.Mongo(Command|Query)Exception`)},
	{"MongoDB", regexp.MustCompile(`(?i)Unrecognized field .* in \$`)},
	{"CouchDB", regexp.MustCompile(`(?i)\bquery_parse_error\b`)},
	{"CouchDB", regexp.MustCompile(`(?i)invalid UTF-8 JSON`)},
	{"CouchDB", regexp.MustCompile(`(?i)\bno_usable_index\b`)},
	{"CouchDB", regexp.MustCompile(`(?i)"reason"\s*:\s*"Selector error`)},
	{"Elasticsearch", regexp.MustCompile(`(?i)\bsearch_phase_execution_exception\b`)},
	{"Elasticsearch", regexp.MustCompile(`(?i)\bquery_shard_exception\b`)},
	{"Elasticsearch", regexp.MustCompile(`(?i)\bparsing_exception\b`)},
	{"Elasticsearch", regexp.MustCompile(`(?i)\bnot_x_content_exception\b`)},
	{"Elasticsearch", regexp.MustCompile(`(?i)\billegal_argument_exception\b`)},
	{"Cassandra", regexp.MustCompile(`(?i)\bInvalidRequest: line \d+`)},
	{"Cassandra", regexp.MustCompile(`(?i)\bCassandra\b.*\bSyntaxException\b`)},
	{"Cassandra", regexp.MustCompile(`(?i)com\.datastax\.driver\.(core\.)?exceptions\.(SyntaxError|InvalidQueryException)`)},
	{"Neo4j", regexp.MustCompile(`(?i)\bNeo\.ClientError\.Statement\b`)},
	{"Neo4j", regexp.MustCompile(`(?i)\bCypherSyntaxError\b`)},
	// The driver's other exceptions cover an unreachable server, an expired
	// session, a failed login and a constraint, none of which is a broken query,
	// so its ClientException counts only beside the parser's "Invalid input".
	{"Neo4j", regexp.MustCompile(`(?is)org\.neo4j\.driver\.[A-Za-z.]*ClientException.{0,400}?Invalid input|Invalid input.{0,400}?org\.neo4j\.driver\.[A-Za-z.]*ClientException`)},
	{"Redis", regexp.MustCompile(`(?i)WRONGTYPE Operation against a key`)},
	{"Redis", regexp.MustCompile(`(?i)ERR wrong number of arguments for`)},
	{"Redis", regexp.MustCompile(`(?i)ERR value is not an integer or out of range`)},
}

// MatchEngineError returns the engine whose error signature appears in body, if
// any. It is exported and pure so it can be unit-tested without network access.
func MatchEngineError(body string) (string, bool) {
	if body == "" {
		return "", false
	}
	// A unique-index conflict is a write that collided with a stored row, not a
	// query the engine could not parse, so no MongoDB driver prefix makes it
	// evidence. The check is scoped to MongoDB: another engine's parse error may
	// echo the input, and the input may contain the same token.
	mongoConflict := duplicateKey.MatchString(body)
	for _, signature := range engineErrors {
		if mongoConflict && signature.Engine == "MongoDB" {
			continue
		}
		if signature.Regex.MatchString(body) {
			return signature.Engine, true
		}
	}
	return "", false
}

// Analyze injects breaking payloads and reports an error-based NoSQL injection
// when an engine error appears that neither the original value nor a harmless
// value produced.
func (a *Analyzer) Analyze(options *analyzers.Options) (bool, string, error) {
	if options == nil || options.FuzzGenerated.Component == nil || options.HttpClient == nil {
		return false, "", nil
	}
	gr := options.FuzzGenerated
	// A generated request without a key names no field to put a payload in: the
	// component would refuse the empty key, and no probe can be built from it.
	if gr.Key == "" {
		return false, "", nil
	}

	defer func() {
		_ = gr.Component.SetValue(gr.Key, gr.OriginalValue)
	}()

	// An error the page shows for the value it was given says nothing about the
	// value that was sent: it may print its own errors, or hold one for another
	// reason. Both controls have to be clean before a probe means anything.
	baselineBody, err := analyzers.SendValueAndReadBody(options, gr.OriginalValue)
	if err != nil {
		return false, "", err
	}
	if _, matched := MatchEngineError(baselineBody); matched {
		return false, "", nil
	}

	controlBody, err := analyzers.SendValueAndReadBody(options, gr.OriginalValue+controlSuffix)
	if err != nil {
		return false, "", err
	}
	if _, matched := MatchEngineError(controlBody); matched {
		return false, "", nil
	}

	for _, payload := range breakingPayloads {
		body, err := analyzers.SendValueAndReadBody(options, gr.OriginalValue+payload)
		if err != nil {
			// one probe that times out or resets must not end the analysis:
			// another payload can still be the one the endpoint chokes on
			continue
		}
		if engine, matched := MatchEngineError(body); matched {
			return true, "nosqli: " + engine + " error triggered by payload " + strconv.Quote(payload), nil
		}
	}
	return false, "", nil
}
