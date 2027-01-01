package jira

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestCreateNewIssueAssigneeField(t *testing.T) {
	tests := []struct {
		name             string
		cloud            bool
		accountID        string
		wantAccountID    string
		wantName         string
		wantHasAccountID bool
		wantHasName      bool
	}{
		{
			name:             "cloud uses accountId",
			cloud:            true,
			accountID:        "5b10ac8d82e05b22cc7d4ef5",
			wantAccountID:    "5b10ac8d82e05b22cc7d4ef5",
			wantHasAccountID: true,
			wantHasName:      false,
		},
		{
			name:             "on-prem uses name",
			cloud:            false,
			accountID:        "jdoe",
			wantName:         "jdoe",
			wantHasAccountID: false,
			wantHasName:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var captured map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rest/api/2/issue") {
					require.NoError(t, json.NewDecoder(r.Body).Decode(&captured))
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"id":"10001","key":"TEST-1","self":"https://example.atlassian.net/rest/api/2/issue/10001"}`))
					return
				}
				http.Error(w, "unexpected endpoint", http.StatusNotFound)
			}))
			defer server.Close()

			integration, err := New(&Options{
				URL:         server.URL,
				Cloud:       tc.cloud,
				AccountID:   tc.accountID,
				Email:       "test@example.test",
				Token:       "test",
				ProjectName: "TEST",
				IssueType:   "Bug",
				StatusNot:   "Done",
			})
			require.NoError(t, err)

			_, err = integration.CreateNewIssue(&output.ResultEvent{
				TemplateID: "test-template",
				Host:       "https://example.test",
				Info:       model.Info{Name: "Test issue"},
			})
			require.NoError(t, err)

			fields, ok := captured["fields"].(map[string]any)
			require.True(t, ok, "expected fields object in request payload")
			assignee, ok := fields["assignee"].(map[string]any)
			require.True(t, ok, "expected assignee object in fields")

			accountID, hasAccountID := assignee["accountId"]
			name, hasName := assignee["name"]
			require.Equal(t, tc.wantHasAccountID, hasAccountID, "assignee.accountId presence mismatch: %v", assignee)
			require.Equal(t, tc.wantHasName, hasName, "assignee.name presence mismatch: %v", assignee)
			if tc.wantHasAccountID {
				require.Equal(t, tc.wantAccountID, accountID)
			}
			if tc.wantHasName {
				require.Equal(t, tc.wantName, name)
			}
		})
	}
}
