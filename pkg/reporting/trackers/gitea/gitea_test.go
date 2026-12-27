package gitea

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

const testIssueTitle = "Test finding (template-id) found on example.com"

type issueRequest struct {
	Page    string
	Limit   string
	State   string
	Keyword string
}

type fakeGitea struct {
	server       *httptest.Server
	requests     []issueRequest
	comments     []int64
	reopened     []int64
	labelPages   []string
	created      int
	createdLabel int
	// labelHandler serves GET /labels when set, so a test can answer with more
	// labels than one page holds.
	labelHandler func(http.ResponseWriter, *http.Request)
	// createResponse is the body POST /issues answers with.
	createResponse map[string]any
	issueHandler   func(http.ResponseWriter, *http.Request, issueRequest)
}

// newFakeGitea starts a local Gitea API stub and returns its tracker integration.
func newFakeGitea(t *testing.T, issueHandler func(http.ResponseWriter, *http.Request, issueRequest)) (*Integration, *fakeGitea) {
	t.Helper()

	fake := &fakeGitea{issueHandler: issueHandler}
	fake.server = httptest.NewServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(fake.server.Close)

	integration, err := New(&Options{
		BaseURL:             fake.server.URL,
		Token:               "test-token",
		ProjectOwner:        "owner",
		ProjectName:         "repo",
		DuplicateIssueCheck: true,
	})
	require.NoError(t, err)
	return integration, fake
}

// serveHTTP records tracker requests and serves the configured fake API responses.
func (f *fakeGitea) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/version"):
		_, _ = w.Write([]byte(`{"version":"1.21.0"}`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/labels"):
		f.labelPages = append(f.labelPages, r.URL.Query().Get("page"))
		if f.labelHandler != nil {
			f.labelHandler(w, r)
			return
		}
		_, _ = w.Write([]byte("[]"))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/labels"):
		f.createdLabel++
		_, _ = w.Write([]byte(`{"id":1001,"name":"created"}`))
	case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/issues/"):
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		issueNumber, _ := strconv.ParseInt(parts[len(parts)-1], 10, 64)
		f.reopened = append(f.reopened, issueNumber)
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues"):
		query := r.URL.Query()
		request := issueRequest{
			Page:    query.Get("page"),
			Limit:   query.Get("limit"),
			State:   query.Get("state"),
			Keyword: query.Get("q"),
		}
		f.requests = append(f.requests, request)
		f.issueHandler(w, r, request)
	case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/comments"):
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		issueNumber, _ := strconv.ParseInt(parts[len(parts)-2], 10, 64)
		f.comments = append(f.comments, issueNumber)
		_, _ = w.Write([]byte(`{"id":1}`))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues"):
		f.created++
		if f.createResponse != nil {
			_ = json.NewEncoder(w).Encode(f.createResponse)
			return
		}
		_, _ = w.Write([]byte(`{"number":99,"title":"created","url":"https://gitea.test/issues/99"}`))
	default:
		http.NotFound(w, r)
	}
}

// writeIssuePage writes issue objects as a JSON API response.
func writeIssuePage(w http.ResponseWriter, issues ...map[string]any) {
	_ = json.NewEncoder(w).Encode(issues)
}

// TestCreateIssueFollowsLinkAfterCappedPageAndComments verifies duplicate detection continues after a capped page.
func TestCreateIssueFollowsLinkAfterCappedPageAndComments(t *testing.T) {
	var server *httptest.Server
	integration, fake := newFakeGitea(t, func(w http.ResponseWriter, r *http.Request, request issueRequest) {
		if request.Page == "1" {
			// Gitea may return only 50 items despite a requested limit of 100.
			w.Header().Set("Link", fmt.Sprintf("<%s%s?limit=100&page=2&state=all>; rel=\"next\"", server.URL, r.URL.Path))
			issues := make([]map[string]any, 50)
			for index := range issues {
				issues[index] = map[string]any{"number": index + 1, "title": "unrelated issue"}
			}
			writeIssuePage(w, issues...)
			return
		}
		writeIssuePage(w, map[string]any{
			"number":   42,
			"title":    testIssueTitle,
			"url":      "https://gitea.test/api/v1/repos/owner/repo/issues/42",
			"html_url": "https://gitea.test/owner/repo/issues/42",
		})
	})
	server = fake.server

	response, err := integration.CreateIssue(testGiteaEvent())
	require.NoError(t, err)
	require.Equal(t, "42", response.IssueID)
	require.Equal(t, "https://gitea.test/owner/repo/issues/42", response.IssueURL)
	require.Equal(t, []int64{42}, fake.comments)
	require.Zero(t, fake.created)
	require.Equal(t, []string{"1", "2"}, []string{fake.requests[0].Page, fake.requests[1].Page})
	for _, request := range fake.requests {
		require.Equal(t, "100", request.Limit)
		require.Equal(t, "all", request.State)
		require.Empty(t, request.Keyword)
	}
}

// TestFindIssueByTitleRespectsMaxPages verifies the configured page limit stops further requests.
func TestFindIssueByTitleRespectsMaxPages(t *testing.T) {
	var server *httptest.Server
	integration, fake := newFakeGitea(t, func(w http.ResponseWriter, r *http.Request, request issueRequest) {
		w.Header().Set("Link", fmt.Sprintf("<%s%s?page=2>; rel=\"next\"", server.URL, r.URL.Path))
		writeIssuePage(w, map[string]any{"number": 1, "title": "unrelated"})
	})
	server = fake.server
	integration.options.DuplicateIssueMaxPages = 1

	issue, err := integration.findIssueByTitle(testIssueTitle)
	require.NoError(t, err)
	require.Nil(t, issue)
	require.Len(t, fake.requests, 1)
	require.Equal(t, "1", fake.requests[0].Page)
}

// TestFindIssueByTitleStopsWhenLinkHeaderHasNoNextPage verifies pagination ends without a next link.
func TestFindIssueByTitleStopsWhenLinkHeaderHasNoNextPage(t *testing.T) {
	integration, fake := newFakeGitea(t, func(w http.ResponseWriter, _ *http.Request, _ issueRequest) {
		writeIssuePage(w, map[string]any{"number": 1, "title": "unrelated"})
	})

	issue, err := integration.findIssueByTitle(testIssueTitle)
	require.NoError(t, err)
	require.Nil(t, issue)
	require.Len(t, fake.requests, 1)
}

// TestFindIssueByTitleRejectsNonAdvancingPage verifies malformed links return an error instead of looping.
func TestFindIssueByTitleRejectsNonAdvancingPage(t *testing.T) {
	var server *httptest.Server
	integration, fake := newFakeGitea(t, func(w http.ResponseWriter, r *http.Request, _ issueRequest) {
		w.Header().Set("Link", fmt.Sprintf("<%s%s?page=1>; rel=\"next\"", server.URL, r.URL.Path))
		writeIssuePage(w, map[string]any{"number": 1, "title": "unrelated"})
	})
	server = fake.server

	issue, err := integration.findIssueByTitle(testIssueTitle)
	require.ErrorContains(t, err, "non-advancing issue page")
	require.Nil(t, issue)
	require.Len(t, fake.requests, 1)
}

// testGiteaEvent builds a small result event for tracker tests.
func testGiteaEvent() *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID: "template-id",
		Host:       "example.com",
		Info:       model.Info{Name: "Test finding"},
	}
}

// TestCreateIssueReopensAClosedDuplicate verifies a finding that comes back
// after its issue was closed reopens it: the comment alone leaves the issue
// closed and the result easy to miss.
func TestCreateIssueReopensAClosedDuplicate(t *testing.T) {
	integration, fake := newFakeGitea(t, func(w http.ResponseWriter, _ *http.Request, _ issueRequest) {
		writeIssuePage(w, map[string]any{
			"number":   42,
			"title":    testIssueTitle,
			"state":    "closed",
			"url":      "https://gitea.test/api/v1/repos/owner/repo/issues/42",
			"html_url": "https://gitea.test/owner/repo/issues/42",
		})
	})

	response, err := integration.CreateIssue(testGiteaEvent())
	require.NoError(t, err)
	require.Equal(t, []int64{42}, fake.reopened, "the closed issue is reopened before the comment")
	require.Equal(t, []int64{42}, fake.comments)
	require.Equal(t, "https://gitea.test/owner/repo/issues/42", response.IssueURL)
	require.Zero(t, fake.created)
}

// TestGetLabelIDsByNamesFindsALabelOnALaterPage verifies the label read walks
// the pages: Gitea returns one page at a time, so a label past the first page
// was read as missing and created again on every report.
func TestGetLabelIDsByNamesFindsALabelOnALaterPage(t *testing.T) {
	integration, fake := newFakeGitea(t, nil)
	fake.labelHandler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			labels := make([]map[string]any, 50)
			for index := range labels {
				labels[index] = map[string]any{"id": index + 1, "name": fmt.Sprintf("label-%d", index)}
			}
			_ = json.NewEncoder(w).Encode(labels)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 999, "name": "Severity: high"}})
	}

	ids, err := integration.getLabelIDsByNames([]string{"Severity: high"})
	require.NoError(t, err)
	require.Equal(t, []int64{999}, ids)
	require.Zero(t, fake.createdLabel, "the label that exists is reused, not created again")
	require.Equal(t, []string{"1", "2"}, fake.labelPages)
}

// TestCreateIssueReportsTheIssuePageURL verifies the reported link opens the
// issue page: the API response's url field points at the JSON endpoint.
func TestCreateIssueReportsTheIssuePageURL(t *testing.T) {
	integration, fake := newFakeGitea(t, nil)
	integration.options.DuplicateIssueCheck = false
	fake.createResponse = map[string]any{
		"number":   99,
		"title":    "created",
		"url":      fake.server.URL + "/api/v1/repos/owner/repo/issues/99",
		"html_url": fake.server.URL + "/owner/repo/issues/99",
	}

	response, err := integration.CreateIssue(testGiteaEvent())
	require.NoError(t, err)
	require.Equal(t, fake.server.URL+"/owner/repo/issues/99", response.IssueURL)
}
