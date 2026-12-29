package nosqli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

const mongoErrorBody = `{"ok":0,"errmsg":"MongoError: unknown top level operator: $ne","code":2}`

func TestAnalyzerRegistered(t *testing.T) {
	require.NotNil(t, analyzers.GetAnalyzer("nosqli"))
	require.Equal(t, "nosqli", (&Analyzer{}).Name())
}

func TestMatchEngineError(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		engine string
		hit    bool
	}{
		{
			name:   "mongo operator error",
			body:   `MongoServerError: unknown operator: $foo`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo object id cast",
			body:   `Cast to ObjectId failed for value "'" at path "_id"`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo java driver stack",
			body:   `at com.mongodb.MongoCommandException: Command failed with error 2`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "couchdb parse error",
			body:   `{"error":"bad_request","reason":"query_parse_error: invalid operator"}`,
			engine: "CouchDB",
			hit:    true,
		},
		{
			name:   "elasticsearch parse failure",
			body:   `{"error":{"type":"parsing_exception","reason":"no [query] registered"}}`,
			engine: "Elasticsearch",
			hit:    true,
		},
		{
			name:   "cassandra invalid request",
			body:   `InvalidRequest: line 1:17 no viable alternative at input 'SELECT'`,
			engine: "Cassandra",
			hit:    true,
		},
		{
			name:   "cypher syntax error",
			body:   `Neo.ClientError.Statement.SyntaxError: Invalid input '=': expected`,
			engine: "Neo4j",
			hit:    true,
		},
		{
			name:   "cassandra java driver syntax error",
			body:   `com.datastax.driver.core.exceptions.SyntaxError: line 1:8 no viable alternative`,
			engine: "Cassandra",
			hit:    true,
		},
		{
			name:   "cassandra java driver invalid query",
			body:   `com.datastax.driver.core.exceptions.InvalidQueryException: unconfigured table users`,
			engine: "Cassandra",
			hit:    true,
		},
		{
			name:   "mongo parse error",
			body:   `MongoParseError: Invalid JSON`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo where string broken by a quote",
			body:   `MongoServerError: SyntaxError: unterminated string literal`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo executor error from a broken where",
			body:   `MongoServerError: Executor error during find command :: caused by :: SyntaxError: unterminated string literal`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo broken regex",
			body:   `MongoServerError: Regular expression is invalid: missing closing parenthesis`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "legacy mongo error with a syntax error",
			body:   `MongoError: SyntaxError: unterminated string literal`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo syntax error with the driver name after the message",
			body:   `{"errmsg":"SyntaxError: unterminated string literal","name":"MongoServerError"}`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo broken regex with the driver name after the message",
			body:   `{"message":"Regular expression is invalid: unmatched parentheses","name":"MongoError"}`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo java command exception for a failed to parse query",
			body:   `com.mongodb.MongoCommandException: Command failed with error 9 (FailedToParse): 'unknown operator'`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "mongo java command exception with a syntax error",
			body:   `com.mongodb.MongoCommandException: Command failed with error 139 (JSInterpreterFailure): 'SyntaxError: unterminated string literal'`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name: "a java command exception for a document validation failure",
			body: `com.mongodb.MongoCommandException: Command failed with error 121 (DocumentValidationFailure): 'Document failed validation'`,
			hit:  false,
		},
		{
			name: "a java command exception for a timeout",
			body: `com.mongodb.MongoCommandException: Command failed with error 50 (MaxTimeMSExpired): 'operation exceeded time limit'`,
			hit:  false,
		},
		{
			name: "a java query exception for an unrelated failure",
			body: `com.mongodb.MongoQueryException: Query failed with error code 13 and error message 'not authorized on app to execute command'`,
			hit:  false,
		},
		{
			name:   "an elasticsearch parse error that echoes E11000 from the input",
			body:   `{"error":{"type":"parsing_exception","reason":"E11000'"}}`,
			engine: "Elasticsearch",
			hit:    true,
		},
		{
			name:   "a mongo parse error that echoes E11000 from the input",
			body:   `MongoServerError: unknown operator: $ne in E11000`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name: "a real duplicate-key write conflict is not parse evidence",
			body: `E11000 duplicate key error collection: app.users index: _id_ dup key: { _id: 1 }`,
			hit:  false,
		},
		{
			name:   "mongo java query exception",
			body:   `com.mongodb.MongoQueryException: Query failed with error code 2`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "redis wrong type",
			body:   `WRONGTYPE Operation against a key holding the wrong kind of value`,
			engine: "Redis",
			hit:    true,
		},
		{
			name: "a page that only mentions mongo",
			body: `We run MongoDB behind the search box. Read the docs for the operator list.`,
			hit:  false,
		},
		{
			name:   "a neo4j driver exception",
			body:   `org.neo4j.driver.exceptions.ClientException: Invalid input '='`,
			engine: "Neo4j",
			hit:    true,
		},
		{
			name: "a neo4j driver exception for an unreachable server",
			body: `org.neo4j.driver.exceptions.ServiceUnavailableException: Unable to connect to localhost:7687`,
			hit:  false,
		},
		{
			name: "a neo4j driver exception for an expired session",
			body: `org.neo4j.driver.exceptions.SessionExpiredException: Connection to the database terminated`,
			hit:  false,
		},
		{
			name: "a neo4j driver exception for a failed login",
			body: `org.neo4j.driver.exceptions.AuthenticationException: The client is unauthorized due to authentication failure`,
			hit:  false,
		},
		{
			name: "a neo4j driver client exception for a constraint",
			body: `org.neo4j.driver.exceptions.ClientException: Node(1) already exists with label User and property username`,
			hit:  false,
		},
		{
			name:   "a neo4j driver client exception with the parser message first",
			body:   `{"message":"Invalid input '=': expected an expression","name":"org.neo4j.driver.exceptions.ClientException"}`,
			engine: "Neo4j",
			hit:    true,
		},
		{
			name:   "a java exception whose evidence comes first",
			body:   `{"message":"Command failed with error 9 (FailedToParse): invalid query","exception":"com.mongodb.MongoCommandException"}`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name:   "a parse error that echoes a duplicate-key token",
			body:   `MongoServerError: SyntaxError: unterminated string literal, value was in E11000`,
			engine: "MongoDB",
			hit:    true,
		},
		{
			name: "a page that tells you to use the neo4j driver",
			body: `Use org.neo4j.driver to connect to the database.`,
			hit:  false,
		},
		{
			name: "input validation that names no engine",
			body: `Invalid input postal code: expected 5 digits`,
			hit:  false,
		},
		{
			name: "a syntax exception with no engine",
			body: `System.SyntaxException: invalid expression`,
			hit:  false,
		},
		{
			name: "a unique-index conflict as the node driver prints it",
			body: `MongoServerError: E11000 duplicate key error collection: app.users index: username_1 dup key: { username: "bob" }`,
			hit:  false,
		},
		{
			name: "a unique-index conflict from the legacy driver",
			body: `MongoError: E11000 duplicate key error collection: app.users index: username_1 dup key: { username: "bob" }`,
			hit:  false,
		},
		{
			name: "a write error that names a duplicate key",
			body: `MongoWriteError: E11000 duplicate key error collection: app.users`,
			hit:  false,
		},
		{
			name: "a bulk write error that names a duplicate key",
			body: `MongoBulkWriteError: E11000 duplicate key error collection: app.users`,
			hit:  false,
		},
		{
			name: "a java write exception that names a duplicate key",
			body: `com.mongodb.MongoWriteException: E11000 duplicate key error collection: app.users`,
			hit:  false,
		},
		{
			name: "a server error that rejects a write on validation",
			body: `MongoServerError: Document failed validation`,
			hit:  false,
		},
		{
			name: "a legacy driver timeout",
			body: `MongoError: connection timed out`,
			hit:  false,
		},
		{
			name: "a mongo network error",
			body: `MongoNetworkError: connect ECONNREFUSED 127.0.0.1:27017`,
			hit:  false,
		},
		{
			name: "a write error with no duplicate key",
			body: `MongoWriteError: document failed validation`,
			hit:  false,
		},
		{
			name: "a bulk write error with no duplicate key",
			body: `MongoBulkWriteError: document failed validation`,
			hit:  false,
		},
		{
			name: "a java driver error that is not a command or query error",
			body: `com.mongodb.MongoSocketReadException: Prematurely reached end of stream`,
			hit:  false,
		},
		{
			name: "a neo4j constraint violation",
			body: `Neo.ClientError.Schema.ConstraintValidationFailed: Node(1) already exists with label User`,
			hit:  false,
		},
		{
			name: "a cassandra host that is unavailable",
			body: `com.datastax.driver.core.exceptions.NoHostAvailableException: All host(s) tried for query failed`,
			hit:  false,
		},
		{
			name: "a cassandra read timeout",
			body: `com.datastax.driver.core.exceptions.ReadTimeoutException: Cassandra timeout during read query`,
			hit:  false,
		},
		{
			name: "a unique-index write conflict",
			body: `E11000 duplicate key error collection: app.users index: username_1 dup key: { username: "bob" }`,
			hit:  false,
		},
		{
			name: "a generic server error",
			body: `{"error":"internal server error","status":500}`,
			hit:  false,
		},
		{
			name: "benign html",
			body: `<html><body><h1>Results</h1><p>3 documents</p></body></html>`,
			hit:  false,
		},
		{
			name: "empty body",
			body: ``,
			hit:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine, hit := MatchEngineError(test.body)
			require.Equal(t, test.hit, hit)
			if test.hit {
				require.Equal(t, test.engine, engine)
			}
		})
	}
}

// an endpoint whose query engine rejects the quote the probe put in the value
// is what the analyzer has to report
func TestAnalyzeReportsAnEngineErrorTheInjectionCaused(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		if value := r.FormValue("q"); strings.ContainsAny(value, `'\`) {
			_, _ = w.Write([]byte(mongoErrorBody))
			return
		}
		_, _ = w.Write([]byte(`{"ok":1,"docs":[]}`))
	}))
	defer server.Close()

	hit, evidence, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.True(t, hit, "an engine error the probe caused was not reported")
	require.Contains(t, evidence, "MongoDB")
	require.Contains(t, evidence, `"'"`, "the evidence does not name the payload that triggered it: %s", evidence)
}

// a page that shows an engine error for the value it was given says nothing
// about a probe, and no probe is worth sending once it did
func TestAnalyzeIgnoresAPageThatAlwaysShowsAnEngineError(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write([]byte(mongoErrorBody))
	}))
	defer server.Close()

	hit, _, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, hit, "an error the baseline already showed was reported as an injection")
	require.Equal(t, 1, requests, "a probe was sent after the original value already produced the error")
}

// a harmless value that produces the error as well means the endpoint, not the
// injection, is what produces it
func TestAnalyzeIgnoresAnErrorTheControlProduces(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		require.NoError(t, r.ParseForm())
		// the control value and a breaking payload both produce the error, so
		// only the control guard can stop the analysis before a probe
		if value := r.FormValue("q"); strings.Contains(value, controlSuffix) || strings.ContainsAny(value, `'\`) {
			_, _ = w.Write([]byte(mongoErrorBody))
			return
		}
		_, _ = w.Write([]byte(`{"ok":1,"docs":[]}`))
	}))
	defer server.Close()

	hit, _, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, hit, "an error the control produced was reported as an injection")
	require.Equal(t, 2, requests, "a probe was sent after the control already produced the error")
}

// a unique-index write conflict is not a parse error: an endpoint that stores a
// slug of the value collides with the row the baseline wrote once the probe's
// quote is stripped, and that conflict says nothing about an injection
func TestAnalyzeIgnoresADuplicateKeyTheBaselineCreated(t *testing.T) {
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the probes reach the body unescaped, so the fixture reads it raw rather
		// than through ParseForm, which rejects a bare semicolon
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		value, err := url.QueryUnescape(strings.TrimPrefix(string(raw), "q="))
		if err != nil {
			value = strings.TrimPrefix(string(raw), "q=")
		}
		slug := strings.Map(func(c rune) rune {
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
				return c
			}
			return -1
		}, strings.ToLower(value))
		if seen[slug] {
			_, _ = w.Write([]byte(`{"errmsg":"MongoServerError: E11000 duplicate key error collection: app.posts index: slug_1 dup key: { slug: \"` + slug + `\" }"}`))
			return
		}
		seen[slug] = true
		_, _ = w.Write([]byte(`{"ok":1}`))
	}))
	defer server.Close()

	hit, evidence, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, hit, "a duplicate key the baseline created was reported as an injection: %s", evidence)
}

// a generated request that names no field cannot carry a probe, so the analyzer
// reports nothing rather than failing on the empty key
func TestAnalyzeStopsWhenTheRequestNamesNoField(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write([]byte(`{"ok":1,"docs":[]}`))
	}))
	defer server.Close()

	options := newFormOptions(t, server.URL)
	options.FuzzGenerated.Key = ""
	hit, _, err := (&Analyzer{}).Analyze(options)
	require.NoError(t, err)
	require.False(t, hit)
	require.Zero(t, requests, "a request was sent for a request that names no field")
}

// an endpoint that answers every probe with a normal response is not vulnerable
func TestAnalyzeReportsNothingWhenTheEndpointHolds(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":1,"docs":[{"title":"a"}]}`))
	}))
	defer server.Close()

	hit, evidence, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, hit, "a normal response was reported as an injection: %s", evidence)
}

// the control suffix carries letters, so a value that lands in a numeric context
// is a syntax error once it is appended and the endpoint stops at the control
// guard: the baseline and the control are the only requests, and a numeric
// endpoint is never probed
func TestAnalyzeStopsWhenTheControlBreaksANumericContext(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		require.NoError(t, r.ParseForm())
		if value := r.FormValue("q"); strings.Trim(value, "0123456789") != "" {
			_, _ = w.Write([]byte(mongoErrorBody))
			return
		}
		_, _ = w.Write([]byte(`{"ok":1,"docs":[]}`))
	}))
	defer server.Close()

	options := newFormOptions(t, server.URL)
	options.FuzzGenerated.Value = "5"
	options.FuzzGenerated.OriginalValue = "5"
	hit, _, err := (&Analyzer{}).Analyze(options)
	require.NoError(t, err)
	require.False(t, hit, "a numeric endpoint was reported as an injection")
	require.Equal(t, 2, requests, "a numeric endpoint was probed after the control broke its query")
}

func TestBreakingPayloadsNonEmpty(t *testing.T) {
	require.NotEmpty(t, breakingPayloads)
	for _, payload := range breakingPayloads {
		require.NotEmpty(t, payload)
	}
}

// newFormOptions builds analyzer options for a request whose form body is fuzzed.
func newFormOptions(t *testing.T, target string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodPost, target+"/", strings.NewReader("q=value"))
	require.NoError(t, err)
	raw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the body component must parse the form")

	return &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     body,
			Key:           "q",
			Value:         "value",
			OriginalValue: "value",
		},
	}
}
