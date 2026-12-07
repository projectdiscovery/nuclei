package servicenow

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	"github.com/segmentio/ksuid"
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
	// returnedName, when set, is the name the lookups answer with instead of the one asked for
	returnedName string
	// looseFirst is how many records with a similar but different name the lookups answer before the exact one
	looseFirst int
	// delay slows the answer of a lookup of incidents, to let concurrent findings overlap
	delay time.Duration
	// lookups answers reference lookups, keyed by table and then by the name that is asked for
	lookups map[string]map[string][]record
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
	case r.Method == http.MethodGet && (r.URL.Path == "/api/now/table/sys_user_group" || r.URL.Path == "/api/now/table/sys_user"):
		table := strings.TrimPrefix(r.URL.Path, "/api/now/table/")
		nameField, name, _ := strings.Cut(r.URL.Query().Get("sysparm_query"), "=")
		answered := []map[string]string{}
		for range f.looseFirst {
			answered = append(answered, map[string]string{"sys_id": callerSysID, nameField: name + " (old)"})
		}
		for _, found := range f.lookups[table][name] {
			shown := name
			if f.returnedName != "" {
				shown = f.returnedName
			}
			answered = append(answered, map[string]string{"sys_id": found.SysID, nameField: shown})
		}
		if limit, err := strconv.Atoi(r.URL.Query().Get("sysparm_limit")); err == nil && limit < len(answered) {
			answered = answered[:limit]
		}
		data, _ := json.Marshal(answered)
		_, _ = w.Write([]byte(`{"result":` + string(data) + `}`))
	case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident":
		time.Sleep(f.delay)
		data, _ := json.Marshal(existing)
		_, _ = w.Write([]byte(`{"result":` + string(data) + `}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident":
		f.mu.Lock()
		if id, _ := f.bodies[len(f.bodies)-1]["correlation_id"].(string); id != "" {
			// like the instance, later lookups find the record that was created
			f.existing = append(f.existing, record{SysID: "abc123", Number: "INC0010001", CorrelationID: id})
		}
		f.mu.Unlock()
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
	fake.existing = []record{{SysID: "abc123", Number: "INC0010001", CorrelationID: correlationKey(testEvent())}}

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

func TestDuplicateCheckSeparatesMatchedURLs(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true})

	first := testEvent()
	first.Matched = "https://example.com/a"
	second := testEvent()
	second.Matched = "https://example.com/b"
	require.NotEqual(t, correlationKey(first), correlationKey(second), "the matched url is part of the key")

	_, err := integration.CreateIssue(first)
	require.NoError(t, err)
	_, err = integration.CreateIssue(second)
	require.NoError(t, err)
	require.Equal(t, 2, fake.countRequests(http.MethodPost), "different matched urls make two incidents")
	require.Equal(t, 0, fake.countRequests(http.MethodPatch))

	_, err = integration.CreateIssue(first)
	require.NoError(t, err)
	require.Equal(t, 2, fake.countRequests(http.MethodPost), "the same finding creates no new incident")
	require.Equal(t, 1, fake.countRequests(http.MethodPatch), "the same finding gets a work note")
}

func TestCorrelationKeyFallsBackToHost(t *testing.T) {
	withoutURL := testEvent()
	withoutURL.Matched = ""
	withURL := testEvent()
	require.NotEmpty(t, correlationKey(withoutURL))
	require.NotEqual(t, correlationKey(withoutURL), correlationKey(withURL))

	other := testEvent()
	other.Matched = ""
	other.Host = "https://other.example.com"
	require.NotEqual(t, correlationKey(withoutURL), correlationKey(other), "the host still separates findings")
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

	for _, bad := range []string{"https://example.service-now.com?", "https://example.service-now.com#", "https://example.service-now.com/?", "https://user:pw@example.service-now.com", "https://example.service-now.com?x=1", "https://example.service-now.com#frag"} {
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

const (
	groupSysID  = "0123456789abcdef0123456789abcdef"
	callerSysID = "fedcba9876543210fedcba9876543210"
)

func TestAssignmentGroupAndCallerNamesAreResolved(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Security Ops", CallerID: "nuclei.bot"})
	fake.lookups = map[string]map[string][]record{
		"sys_user_group": {"Security Ops": {{SysID: groupSysID}}},
		"sys_user":       {"nuclei.bot": {{SysID: callerSysID}}},
	}

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	body := fake.lastBody()
	require.Equal(t, groupSysID, body["assignment_group"], "the name is sent as the sys_id of the group")
	require.Equal(t, callerSysID, body["caller_id"], "the name is sent as the sys_id of the user")

	_, err = integration.CreateIssue(testEvent())
	require.NoError(t, err)
	require.Equal(t, 2, fake.countRequests(http.MethodGet), "each name is looked up once and then cached")
}

func TestSysIDsAreUsedWithoutLookup(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: groupSysID, CallerID: callerSysID})

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	require.Equal(t, 0, fake.countRequests(http.MethodGet), "a sys_id needs no lookup")
	require.Equal(t, groupSysID, fake.lastBody()["assignment_group"])
	require.Equal(t, callerSysID, fake.lastBody()["caller_id"])
}

func TestUnknownOrAmbiguousNamesFailWithoutCreating(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Missing Group"})
	_, err := integration.CreateIssue(testEvent())
	require.Error(t, err)
	require.Contains(t, err.Error(), "Missing Group")
	require.Equal(t, 0, fake.countRequests(http.MethodPost), "no record is created with an unresolved group")

	integration, fake = newFakeServiceNow(t, &Options{Token: "token", CallerID: "dup"})
	fake.lookups = map[string]map[string][]record{"sys_user": {"dup": {{SysID: callerSysID}, {SysID: groupSysID}}}}
	_, err = integration.CreateIssue(testEvent())
	require.Error(t, err, "a name that matches two users is ambiguous")
	require.Equal(t, 0, fake.countRequests(http.MethodPost))
}

func TestDuplicateCheckIgnoresNonExactMatches(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true})
	// the instance compares loosely, so it can return a different incident
	fake.existing = []record{{SysID: "other1", Number: "INC1", CorrelationID: strings.ToUpper(correlationKey(testEvent()))}, {SysID: "other2", Number: "INC2", CorrelationID: "unrelated"}}

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	require.Equal(t, 0, fake.countRequests(http.MethodPatch), "an incident that is not the same finding gets no note")
	require.Equal(t, 1, fake.countRequests(http.MethodPost), "a new record is created instead")
}

func TestDuplicateCheckStaysInAssignmentGroup(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true, AssignmentGroup: groupSysID})
	fake.existing = []record{{SysID: "abc123", Number: "INC0010001", CorrelationID: correlationKey(testEvent())}}

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err)
	fake.mu.Lock()
	query := fake.queries[0]
	fake.mu.Unlock()
	require.Contains(t, query, "assignment_group%3D"+groupSysID)
}

// TestDuplicateCheckKeepsHostsApart creates two findings whose summaries are the
// same until past the short_description limit. They are on different hosts, so
// they must end up as two incidents, not one incident with a work note.
func TestDuplicateCheckKeepsHostsApart(t *testing.T) {
	var (
		mu        sync.Mutex
		incidents []map[string]any
		patches   int
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			// answer as the instance does: only the active incidents that match the query terms
			terms := map[string]string{}
			for _, term := range strings.Split(r.URL.Query().Get("sysparm_query"), "^") {
				if name, value, ok := strings.Cut(term, "="); ok {
					terms[name] = value
				}
			}
			matches := []map[string]any{}
			for _, incident := range incidents {
				ok := true
				for _, field := range []string{"short_description", "correlation_id"} {
					if want, set := terms[field]; set && !strings.EqualFold(want, fmt.Sprint(incident[field])) {
						ok = false
					}
				}
				if ok {
					matches = append(matches, incident)
				}
			}
			data, _ := json.Marshal(matches)
			_, _ = w.Write([]byte(`{"result":` + string(data) + `}`))
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["sys_id"] = fmt.Sprintf("sys%d", len(incidents)+1)
			body["number"] = fmt.Sprintf("INC%07d", len(incidents)+1)
			incidents = append(incidents, body)
			data, _ := json.Marshal(body)
			_, _ = w.Write([]byte(`{"result":` + string(data) + `}`))
		case http.MethodPatch:
			patches++
			_, _ = w.Write([]byte(`{"result":{"sys_id":"sys1","number":"INC0000001"}}`))
		}
	}))
	t.Cleanup(server.Close)

	integration, err := New(&Options{InstanceURL: server.URL, Token: "token", DuplicateIssueCheck: true})
	require.NoError(t, err)

	newEvent := func(host string) *output.ResultEvent {
		event := testEvent()
		event.Info.Name = strings.Repeat("a", summaryMaxLength+50)
		event.Host = host
		event.Matched = host + "/"
		return event
	}
	first, second := newEvent("https://one.example.com"), newEvent("https://two.example.com")
	require.Equal(t, truncate(format.Summary(first), summaryMaxLength), truncate(format.Summary(second), summaryMaxLength),
		"the hosts are past the summary limit, so the truncated summaries are the same")

	a, err := integration.CreateIssue(first)
	require.NoError(t, err)
	b, err := integration.CreateIssue(second)
	require.NoError(t, err)
	require.NotEqual(t, a.IssueID, b.IssueID)

	mu.Lock()
	require.Len(t, incidents, 2, "a finding on another host is its own incident")
	require.Zero(t, patches, "no work note is added to the incident of another host")
	mu.Unlock()

	// the same finding again is still a duplicate
	_, err = integration.CreateIssue(first)
	require.NoError(t, err)
	mu.Lock()
	require.Len(t, incidents, 2)
	require.Equal(t, 1, patches)
	mu.Unlock()

	// another template on the same host is not a duplicate either
	other := newEvent("https://one.example.com")
	other.TemplateID = "other-template"
	_, err = integration.CreateIssue(other)
	require.NoError(t, err)
	mu.Lock()
	require.Len(t, incidents, 3)
	mu.Unlock()
}

func TestNamesStartingWithScriptSchemeAreRejected(t *testing.T) {
	for _, name := range []string{"JavaScript:gs.getUserID()", "data:text/html,x", "VBScript:msgbox"} {
		t.Run(name, func(t *testing.T) {
			integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: name})
			_, err := integration.CreateIssue(testEvent())
			require.Error(t, err)
			require.Equal(t, 0, fake.countRequests(http.MethodGet), "the name is not sent to the instance")
			require.Equal(t, 0, fake.countRequests(http.MethodPost))
		})
	}
}

func TestResolvedNameMustMatchExactly(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Security Ops"})
	fake.lookups = map[string]map[string][]record{"sys_user_group": {"Security Ops": {{SysID: groupSysID}}}}
	fake.returnedName = "Other Group"

	_, err := integration.CreateIssue(testEvent())
	require.Error(t, err, "a record with a different name is not the group that was asked for")
	require.Equal(t, 0, fake.countRequests(http.MethodPost))
	integration.mu.Lock()
	require.Empty(t, integration.resolved, "a mismatch is not cached")
	integration.mu.Unlock()
}

func TestConcurrentFindingsCreateOneRecordWithDuplicateCheck(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", DuplicateIssueCheck: true})
	fake.delay = 50 * time.Millisecond

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = integration.CreateIssue(testEvent())
		}()
	}
	wg.Wait()
	require.Equal(t, 4, fake.countRequests(http.MethodGet), "each finding checks for a duplicate")
	require.Equal(t, 1, fake.countRequests(http.MethodPost), "one record is created, the other findings add a note to it")
	require.Equal(t, 3, fake.countRequests(http.MethodPatch))
}

func TestResolvedNameIsFoundBehindLooseMatches(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Security Ops"})
	fake.lookups = map[string]map[string][]record{"sys_user_group": {"Security Ops": {{SysID: groupSysID}}}}
	fake.looseFirst = 5

	_, err := integration.CreateIssue(testEvent())
	require.NoError(t, err, "records with a similar name must not hide the exact one")
	require.Equal(t, 1, fake.countRequests(http.MethodPost))
}

func TestCorrelationKeyIgnoresQueryValues(t *testing.T) {
	first := testEvent()
	first.Matched = "https://example.com/vulnerable?cache=abcd1234"
	second := testEvent()
	second.Matched = "https://example.com/vulnerable?cache=wxyz5678#top"
	require.Equal(t, correlationKey(first), correlationKey(second), "a generated query value must not change the key")

	other := testEvent()
	other.Matched = "https://example.com/other?cache=abcd1234"
	require.NotEqual(t, correlationKey(first), correlationKey(other), "the path still separates findings")
}

func TestCorrelationKeyIgnoresGeneratedPathValues(t *testing.T) {
	first := testEvent()
	first.Matched = "https://example.com/files/" + ksuid.New().String() + "/view"
	second := testEvent()
	second.Matched = "https://example.com/files/" + ksuid.New().String() + "/view"
	require.NotEqual(t, first.Matched, second.Matched)
	require.Equal(t, correlationKey(first), correlationKey(second), "a value generated by {{randstr}} in the path must not change the key")

	inFile := testEvent()
	inFile.Matched = "https://example.com/a-" + ksuid.New().String() + ".txt"
	inFileAgain := testEvent()
	inFileAgain.Matched = "https://example.com/a-" + ksuid.New().String() + ".txt"
	require.Equal(t, correlationKey(inFile), correlationKey(inFileAgain))
}

func TestCorrelationKeyKeepsOrdinaryPathValues(t *testing.T) {
	other := testEvent()
	other.Matched = "https://example.com/files/" + ksuid.New().String() + "/edit"
	first := testEvent()
	first.Matched = "https://example.com/files/" + ksuid.New().String() + "/view"
	require.NotEqual(t, correlationKey(first), correlationKey(other), "the rest of the path still separates findings")

	// A 27 character identifier whose time is not recent is a real value, not a generated one.
	oldA := testEvent()
	oldA.Matched = "https://example.com/items/" + oldKSUID(t)
	oldB := testEvent()
	oldB.Matched = "https://example.com/items/" + oldKSUID(t)
	require.NotEqual(t, correlationKey(oldA), correlationKey(oldB))

	hashA := testEvent()
	hashA.Matched = "https://example.com/blob/0123456789abcdef0123456789abcdef01234567"
	hashB := testEvent()
	hashB.Matched = "https://example.com/blob/89abcdef0123456789abcdef0123456789abcdef"
	require.NotEqual(t, correlationKey(hashA), correlationKey(hashB))
}

func oldKSUID(t *testing.T) string {
	t.Helper()
	id, err := ksuid.NewRandomWithTime(time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	return id.String()
}

func TestResolvedNameFailsWhenTheResultIsCut(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Security Ops"})
	fake.lookups = map[string]map[string][]record{"sys_user_group": {"Security Ops": {{SysID: groupSysID}}}}
	fake.looseFirst = maxReferenceCandidates

	_, err := integration.CreateIssue(testEvent())
	require.ErrorContains(t, err, "use its sys_id", "a full page may hide an exact match or a second one")
	require.Equal(t, 0, fake.countRequests(http.MethodPost))
	integration.mu.Lock()
	require.Empty(t, integration.resolved, "a cut result is not cached")
	integration.mu.Unlock()
}

func TestResolvedNameFailsWhenASecondExactMatchMayBeCut(t *testing.T) {
	integration, fake := newFakeServiceNow(t, &Options{Token: "token", AssignmentGroup: "Security Ops"})
	fake.lookups = map[string]map[string][]record{"sys_user_group": {"Security Ops": {{SysID: groupSysID}, {SysID: callerSysID}}}}
	fake.looseFirst = maxReferenceCandidates - 1

	_, err := integration.CreateIssue(testEvent())
	require.Error(t, err, "one exact match is visible, but a second one is past the page")
	require.Equal(t, 0, fake.countRequests(http.MethodPost))
}
