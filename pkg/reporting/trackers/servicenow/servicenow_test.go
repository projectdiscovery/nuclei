package servicenow

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	"github.com/stretchr/testify/require"
)

func testEvent() *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID: "test-template",
		Host:       "https://example.com",
		Matched:    "https://example.com/",
		Info:       model.Info{Name: "Test finding", SeverityHolder: severity.Holder{Severity: severity.High}},
	}
}

// fakeServiceNow records the requests of the tracker and answers as the Table API.
type fakeServiceNow struct {
	server *httptest.Server

	mu         sync.Mutex
	authHeader []string
	requests   []string
	bodies     []map[string]any
	queries    []string
	existing   []record
}

func newFakeServiceNow(t *testing.T, options *Options) (*Integration, *fakeServiceNow) {
	t.Helper()

	fake := &fakeServiceNow{}
	fake.server = httptest.NewServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(fake.server.Close)

	options.InstanceURL = fake.server.URL
	integration, err := New(options)
	require.NoError(t, err)
	return integration, fake
}

func (f *fakeServiceNow) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	f.mu.Lock()
	f.authHeader = append(f.authHeader, r.Header.Get("Authorization"))
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.URL.RawQuery != "" {
		f.queries = append(f.queries, r.URL.RawQuery)
	}
	if r.Body != nil {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.bodies = append(f.bodies, body)
	}
	existing := f.existing
	f.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident":
		data, _ := json.Marshal(existing)
		_, _ = w.Write([]byte(`{"result":` + string(data) + `}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident":
		_, _ = w.Write([]byte(`{"result":{"sys_id":"abc123","number":"INC0010001"}}`))
	case r.Method == http.MethodPatch && r.URL.Path == "/api/now/table/incident/abc123":
		_, _ = w.Write([]byte(`{"result":{"sys_id":"abc123","number":"INC0010001"}}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeServiceNow) lastBody() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[len(f.bodies)-1]
}

func (f *fakeServiceNow) countRequests(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, request := range f.requests {
		if strings.HasPrefix(request, method+" ") {
			count++
		}
	}
	return count
}

func TestCreateIssueCreatesRecord(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Username: "user", Password: "pass"})
	event := testEvent()

	response, err := integration.CreateIssue(event)
	require.NoError(t, err)
	require.Equal(t, "INC0010001", response.IssueID)
	require.Contains(t, response.IssueURL, "nav_to.do")
	require.Contains(t, response.IssueURL, "sys_id%3Dabc123")

	body := fake.lastBody()
	require.Equal(t, format.Summary(event), body["short_description"])
	require.Contains(t, body["description"], "Test finding")
}

func TestCreateIssueBasicAndBearerAuth(t *testing.T) {
	basic, fakeBasic := newFakeServiceNow(t, &Options{Username: "user", Password: "pass"})
	_, err := basic.CreateIssue(testEvent())
	require.NoError(t, err)

	bearer, fakeBearer := newFakeServiceNow(t, &Options{Username: "user", Password: "pass", Token: "token"})
	_, err = bearer.CreateIssue(testEvent())
	require.NoError(t, err)

	require.Equal(t, []string{"Basic dXNlcjpwYXNz"}, fakeBasic.authHeader)
	require.Equal(t, []string{"Bearer token"}, fakeBearer.authHeader)
}

func TestCreateIssueSeverityAsPriority(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", SeverityAsPriority: true})

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)

	body := fake.lastBody()
	require.Equal(t, "1", body["impact"], "high severity maps to the highest impact")
	require.Equal(t, "1", body["urgency"])
}

func TestCreateIssueErrorIncludesStatusAndMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"Invalid table"}}`))
	}))
	t.Cleanup(server.Close)

	integration, err := New(&Options{InstanceURL: server.URL, Token: "token"})
	require.NoError(t, err)

	_, err = integration.CreateIssue(testEvent())
	require.Error(t, err)
	require.Contains(t, err.Error(), "400")
	require.Contains(t, err.Error(), "Invalid table")
}

func TestDuplicateIssueCheckAddsWorkNote(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true})
	fake.existing = []record{{SysID: "abc123", Number: "INC0010001"}}

	response, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	require.Equal(t, "INC0010001", response.IssueID)

	require.Equal(t, 1, fake.countRequests(http.MethodGet), "the duplicate search runs first")
	require.Equal(t, 1, fake.countRequests(http.MethodPatch), "the existing record gets a work note")
	require.Equal(t, 0, fake.countRequests(http.MethodPost), "no new record is created")

	fake.mu.Lock()
	query := fake.queries[0]
	fake.mu.Unlock()
	require.Contains(t, query, "active%3Dtrue", "the search is for active records")

	body := fake.lastBody()
	require.Contains(t, body["work_notes"], "Test finding")
}

func TestDuplicateIssueCheckCreatesWhenNoMatch(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true})

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	require.Equal(t, 1, fake.countRequests(http.MethodGet))
	require.Equal(t, 1, fake.countRequests(http.MethodPost))
}

func TestExtraFieldsDoNotOverrideNamedFields(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{
		Token:       "token",
		ExtraFields: map[string]string{"short_description": "overridden", "u_custom": "custom-value"},
	})
	event := testEvent()

	_, err := integration.CreateIssue(event)
	require.NoError(t, err)

	body := fake.lastBody()
	require.Equal(t, format.Summary(event), body["short_description"], "named fields win over extra fields")
	require.Equal(t, "custom-value", body["u_custom"])
}

func TestSummaryIsTruncated(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token"})
	event := testEvent()
	event.Info.Name = strings.Repeat("a", summaryMaxLength+50)

	_, err := integration.CreateIssue(event)
	require.NoError(t, err)

	summary, ok := fake.lastBody()["short_description"].(string)
	require.True(t, ok)
	require.LessOrEqual(t, len(summary), summaryMaxLength)
}

func TestNewValidatesOptions(t *testing.T) {
	_, err := New(&Options{InstanceURL: "not-a-url", Token: "token"})
	require.Error(t, err, "an invalid instance url is rejected")

	_, err = New(&Options{InstanceURL: "https://example.service-now.com"})
	require.Error(t, err, "missing credentials are rejected")

	_, err = New(&Options{InstanceURL: "https://example.service-now.com", Token: "token", Table: "bad table"})
	require.Error(t, err, "a table name with a space is rejected")

	for _, bad := range []string{"https://user:pw@example.service-now.com", "https://example.service-now.com?x=1", "https://example.service-now.com#frag"} {
		_, err = New(&Options{InstanceURL: bad, Token: "token"})
		require.Error(t, err, "%s is rejected", bad)
	}

	_, err = New(&Options{InstanceURL: "https://example.service-now.com/", Token: "token"})
	require.NoError(t, err)
}

func TestOversizedSuccessResponseIsBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"sys_id":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBody+1024)))
		_, _ = w.Write([]byte(`"}}`))
	}))
	t.Cleanup(server.Close)

	integration, err := New(&Options{InstanceURL: server.URL, Token: "token"})
	require.NoError(t, err)
	_, err = integration.CreateIssue(testEvent())
	require.Error(t, err, "a response past the limit is not accepted")
}
