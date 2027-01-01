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
	Type    string
	Keyword string
}

type fakeLabel struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type fakeGitea struct {
	server       *httptest.Server
	requests     []issueRequest
	comments     []int64
	created      int
	createdWith  []int64
	edits        []map[string]any
	editStatus   int
	labels       []fakeLabel
	labelPageCap int
	labelLists   int
	issueHandler func(http.ResponseWriter, *http.Request, issueRequest)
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
		f.labelLists++
		_ = json.NewEncoder(w).Encode(f.labelPage(r))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/labels"):
		var label fakeLabel
		_ = json.NewDecoder(r.Body).Decode(&label)
		label.ID = int64(len(f.labels) + 1)
		f.labels = append(f.labels, label)
		_ = json.NewEncoder(w).Encode(label)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues"):
		query := r.URL.Query()
		request := issueRequest{
			Page:    query.Get("page"),
			Limit:   query.Get("limit"),
			State:   query.Get("state"),
			Type:    query.Get("type"),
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
		var body struct {
			Labels []int64 `json:"labels"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.created++
		f.createdWith = body.Labels
		_, _ = w.Write([]byte(`{"number":99,"title":"created","url":"https://gitea.test/api/v1/issues/99","html_url":"https://gitea.test/issues/99"}`))
	case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/issues/"):
		edit := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&edit)
		edit["path"] = r.URL.Path
		f.edits = append(f.edits, edit)
		if f.editStatus != 0 {
			w.WriteHeader(f.editStatus)
		}
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

// labelPage pages the labels the way Gitea 1.26 and later do, where page 0 is
// the first page and a limit of 0 is the default of 30.
func (f *fakeGitea) labelPage(r *http.Request) []fakeLabel {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	page = max(page, 1)
	if limit <= 0 {
		limit = 30
	}
	if f.labelPageCap > 0 {
		limit = min(limit, f.labelPageCap)
	}
	start := min((page-1)*limit, len(f.labels))
	return f.labels[start:min(start+limit, len(f.labels))]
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
			"state":    "open",
			"url":      "https://gitea.test/api/v1/issues/42",
			"html_url": "https://gitea.test/issues/42",
		})
	})
	server = fake.server

	response, err := integration.CreateIssue(testGiteaEvent())
	require.NoError(t, err)
	require.Equal(t, "42", response.IssueID)
	require.Equal(t, "https://gitea.test/issues/42", response.IssueURL)
	require.Equal(t, []int64{42}, fake.comments)
	require.Zero(t, fake.created)
	require.Empty(t, fake.edits, "an open issue needs no state change")
	require.Equal(t, []string{"1", "2"}, []string{fake.requests[0].Page, fake.requests[1].Page})
	for _, request := range fake.requests {
		require.Equal(t, "100", request.Limit)
		require.Equal(t, "all", request.State)
		require.Equal(t, "issues", request.Type, "a pull request is not a duplicate issue")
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

// TestCreateIssueReopensClosedDuplicate verifies a finding that comes back opens its closed issue again.
func TestCreateIssueReopensClosedDuplicate(t *testing.T) {
	closedIssue := func(w http.ResponseWriter, _ *http.Request, _ issueRequest) {
		writeIssuePage(w, map[string]any{
			"number":   7,
			"title":    testIssueTitle,
			"state":    "closed",
			"html_url": "https://gitea.test/issues/7",
		})
	}

	t.Run("reopened", func(t *testing.T) {
		integration, fake := newFakeGitea(t, closedIssue)

		response, err := integration.CreateIssue(testGiteaEvent())
		require.NoError(t, err)
		require.Equal(t, "7", response.IssueID)
		require.Equal(t, "https://gitea.test/issues/7", response.IssueURL)
		require.Equal(t, []int64{7}, fake.comments)
		require.Zero(t, fake.created)
		require.Len(t, fake.edits, 1)
		require.True(t, strings.HasSuffix(fake.edits[0]["path"].(string), "/issues/7"))
		require.Equal(t, "open", fake.edits[0]["state"])
	})

	t.Run("refused by the server", func(t *testing.T) {
		integration, fake := newFakeGitea(t, closedIssue)
		fake.editStatus = http.StatusForbidden

		_, err := integration.CreateIssue(testGiteaEvent())
		require.ErrorContains(t, err, "error reopening issue 7")
		require.Equal(t, []int64{7}, fake.comments, "the new evidence is kept")
	})
}

// TestCreateIssuePrefersOpenDuplicate verifies a closed copy is left alone while another copy is open.
func TestCreateIssuePrefersOpenDuplicate(t *testing.T) {
	closedCopy := map[string]any{"number": 9, "title": testIssueTitle, "state": "closed"}
	olderClosedCopy := map[string]any{"number": 3, "title": testIssueTitle, "state": "closed"}
	openCopy := map[string]any{"number": 5, "title": testIssueTitle, "state": "open"}

	tests := []struct {
		name     string
		pages    [][]map[string]any
		maxPages int
		want     int64
		reopened bool
	}{
		{name: "same page", pages: [][]map[string]any{{closedCopy, openCopy}}, want: 5},
		{name: "later page", pages: [][]map[string]any{{closedCopy}, {openCopy}}, want: 5},
		{name: "all closed", pages: [][]map[string]any{{closedCopy}, {olderClosedCopy}}, want: 9, reopened: true},
		{name: "open copy past the page limit", pages: [][]map[string]any{{closedCopy}, {openCopy}}, maxPages: 1, want: 9, reopened: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var server *httptest.Server
			integration, fake := newFakeGitea(t, func(w http.ResponseWriter, r *http.Request, request issueRequest) {
				page, err := strconv.Atoi(request.Page)
				if err != nil || page < 1 || page > len(tt.pages) {
					http.Error(w, "unexpected page", http.StatusBadRequest)
					return
				}
				if page < len(tt.pages) {
					w.Header().Set("Link", fmt.Sprintf("<%s%s?page=%d>; rel=\"next\"", server.URL, r.URL.Path, page+1))
				}
				writeIssuePage(w, tt.pages[page-1]...)
			})
			server = fake.server
			integration.options.DuplicateIssueMaxPages = tt.maxPages

			response, err := integration.CreateIssue(testGiteaEvent())
			require.NoError(t, err)
			require.Equal(t, strconv.FormatInt(tt.want, 10), response.IssueID)
			require.Equal(t, []int64{tt.want}, fake.comments)
			require.Zero(t, fake.created)
			if tt.reopened {
				require.Len(t, fake.edits, 1)
			} else {
				require.Empty(t, fake.edits)
			}
		})
	}
}

// TestCreateIssueReportsBrowserURL verifies the result links to the issue page and not to the API.
func TestCreateIssueReportsBrowserURL(t *testing.T) {
	integration, _ := newFakeGitea(t, func(w http.ResponseWriter, _ *http.Request, _ issueRequest) {
		writeIssuePage(w)
	})

	response, err := integration.CreateIssue(testGiteaEvent())
	require.NoError(t, err)
	require.Equal(t, "99", response.IssueID)
	require.Equal(t, "https://gitea.test/issues/99", response.IssueURL)
}

// TestCreateIssueReusesLabelPastFirstPage verifies an existing label is found on any page and not created again.
func TestCreateIssueReusesLabelPastFirstPage(t *testing.T) {
	const existing = 120
	newTracker := func(t *testing.T, label string) (*Integration, *fakeGitea) {
		integration, fake := newFakeGitea(t, func(w http.ResponseWriter, _ *http.Request, _ issueRequest) {
			writeIssuePage(w)
		})
		integration.options.IssueLabel = label
		for id := 1; id <= existing; id++ {
			fake.labels = append(fake.labels, fakeLabel{ID: int64(id), Name: fmt.Sprintf("label-%d", id)})
		}
		return integration, fake
	}

	for _, pageCap := range []int{0, 20} {
		t.Run(fmt.Sprintf("page cap %d", pageCap), func(t *testing.T) {
			integration, fake := newTracker(t, "label-115")
			fake.labelPageCap = pageCap

			_, err := integration.CreateIssue(testGiteaEvent())
			require.NoError(t, err)
			require.Len(t, fake.labels, existing, "no label is created")
			require.Equal(t, []int64{115}, fake.createdWith)
		})
	}

	t.Run("stops at the page that has the label", func(t *testing.T) {
		integration, fake := newTracker(t, "label-1")

		_, err := integration.CreateIssue(testGiteaEvent())
		require.NoError(t, err)
		require.Equal(t, 1, fake.labelLists)
	})

	t.Run("missing label is created once", func(t *testing.T) {
		integration, fake := newTracker(t, "new-label")

		for range 2 {
			_, err := integration.CreateIssue(testGiteaEvent())
			require.NoError(t, err)
			require.Len(t, fake.labels, existing+1)
			require.Equal(t, []int64{existing + 1}, fake.createdWith)
		}
	})
}

// testGiteaEvent builds a small result event for tracker tests.
func testGiteaEvent() *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID: "template-id",
		Host:       "example.com",
		Info:       model.Info{Name: "Test finding"},
	}
}
