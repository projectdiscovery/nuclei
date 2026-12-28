package gitea

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"code.gitea.io/sdk/gitea"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Integration is a client for an issue tracker integration
type Integration struct {
	client  *gitea.Client
	options *Options
}

// Options contains the configuration options for gitea issue tracker client
type Options struct {
	// BaseURL (optional) is the self-hosted Gitea application url
	BaseURL string `yaml:"base-url" validate:"omitempty,url"`
	// Token is the token for gitea account.
	Token string `yaml:"token" validate:"required"`
	// ProjectOwner is the owner (user or org) of the repository.
	ProjectOwner string `yaml:"project-owner" validate:"required"`
	// ProjectName is the name of the repository.
	ProjectName string `yaml:"project-name" validate:"required"`
	// IssueLabel is the label of the created issue type
	IssueLabel string `yaml:"issue-label"`
	// SeverityAsLabel (optional) adds the severity as the label of the created
	// issue.
	SeverityAsLabel bool `yaml:"severity-as-label"`
	// AllowList contains a list of allowed events for this tracker
	AllowList *filters.Filter `yaml:"allow-list"`
	// DenyList contains a list of denied events for this tracker
	DenyList *filters.Filter `yaml:"deny-list"`
	// DuplicateIssueCheck is a bool to enable duplicate tracking issue check and update the newest
	DuplicateIssueCheck bool `yaml:"duplicate-issue-check" default:"false"`
	// DuplicateIssuePageSize controls how many issues are fetched per page when searching for duplicates.
	// If unset or <=0, a default of 100 is used.
	DuplicateIssuePageSize int `yaml:"duplicate-issue-page-size" default:"100"`
	// DuplicateIssueMaxPages limits how many pages are fetched when searching for duplicates.
	// If unset or <=0, all pages are fetched until exhaustion.
	DuplicateIssueMaxPages int `yaml:"duplicate-issue-max-pages" default:"0"`

	HttpClient *retryablehttp.Client `yaml:"-"`
	OmitRaw    bool                  `yaml:"-"`
}

// New creates a new issue tracker integration client based on options.
func New(options *Options) (*Integration, error) {

	var opts []gitea.ClientOption
	opts = append(opts, gitea.SetToken(options.Token))

	if options.HttpClient != nil {
		opts = append(opts, gitea.SetHTTPClient(options.HttpClient.HTTPClient))
	}

	var remote string
	if options.BaseURL != "" {
		parsed, err := url.Parse(options.BaseURL)
		if err != nil {
			return nil, errors.Wrap(err, "could not parse custom baseurl")
		}
		if !strings.HasSuffix(parsed.Path, "/") {
			parsed.Path += "/"
		}
		remote = parsed.String()
	} else {
		remote = `https://gitea.com/`
	}

	git, err := gitea.NewClient(remote, opts...)
	if err != nil {
		return nil, err
	}

	return &Integration{client: git, options: options}, nil
}

// CreateIssue creates an issue in the tracker
func (i *Integration) CreateIssue(event *output.ResultEvent) (*filters.CreateIssueResponse, error) {
	summary := format.Summary(event)
	description := format.CreateReportDescription(event, util.MarkdownFormatter{}, i.options.OmitRaw)

	labels := []string{}
	severityLabel := fmt.Sprintf("Severity: %s", event.Info.SeverityHolder.Severity.String())
	if i.options.SeverityAsLabel && severityLabel != "" {
		labels = append(labels, severityLabel)
	}
	if label := i.options.IssueLabel; label != "" {
		labels = append(labels, label)
	}
	customLabels, err := i.getLabelIDsByNames(labels)
	if err != nil {
		return nil, err
	}

	var issue *gitea.Issue
	if i.options.DuplicateIssueCheck {
		issue, err = i.findIssueByTitle(summary)
		if err != nil {
			return nil, err
		}
	}

	if issue == nil {
		createdIssue, _, err := i.client.CreateIssue(i.options.ProjectOwner, i.options.ProjectName, gitea.CreateIssueOption{
			Title:  summary,
			Body:   description,
			Labels: customLabels,
		})
		if err != nil {
			return nil, err
		}
		return &filters.CreateIssueResponse{
			IssueID:  strconv.FormatInt(createdIssue.Index, 10),
			IssueURL: createdIssue.HTMLURL,
		}, nil
	}

	_, _, err = i.client.CreateIssueComment(i.options.ProjectOwner, i.options.ProjectName, issue.Index, gitea.CreateIssueCommentOption{
		Body: description,
	})
	if err != nil {
		return nil, err
	}
	if issue.State == gitea.StateClosed {
		reopen := gitea.StateOpen
		_, _, err = i.client.EditIssue(i.options.ProjectOwner, i.options.ProjectName, issue.Index, gitea.EditIssueOption{
			State: &reopen,
		})
		if err != nil {
			return nil, fmt.Errorf("error reopening issue %d: %w", issue.Index, err)
		}
	}
	return &filters.CreateIssueResponse{
		IssueID:  strconv.FormatInt(issue.Index, 10),
		IssueURL: issue.HTMLURL,
	}, nil
}

func (i *Integration) CloseIssue(event *output.ResultEvent) error {
	// TODO: Implement
	return nil
}

// ShouldFilter determines if an issue should be logged to this tracker
func (i *Integration) ShouldFilter(event *output.ResultEvent) bool {
	if i.options.AllowList != nil && !i.options.AllowList.GetMatch(event) {
		return false
	}

	if i.options.DenyList != nil && i.options.DenyList.GetMatch(event) {
		return false
	}

	return true
}

// findIssueByTitle searches every linked issue page for an exact title match. An
// open issue is preferred, so that a closed copy of it is not reopened.
func (i *Integration) findIssueByTitle(title string) (*gitea.Issue, error) {
	// Fetch issues in pages to ensure older issues are also checked for duplicates.
	pageSize := i.options.DuplicateIssuePageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	maxPages := i.options.DuplicateIssueMaxPages

	opts := gitea.ListIssueOption{
		// Without a type Gitea lists pull requests too, and a merged one cannot
		// be reopened.
		Type:  gitea.IssueTypeIssue,
		State: gitea.StateAll,
		ListOptions: gitea.ListOptions{
			Page:     1,
			PageSize: pageSize,
		},
	}

	var closedIssue *gitea.Issue
	for {
		if maxPages > 0 && opts.Page > maxPages {
			return closedIssue, nil
		}

		issueList, response, err := i.client.ListRepoIssues(i.options.ProjectOwner, i.options.ProjectName, opts)
		if err != nil {
			return nil, err
		}

		for _, issue := range issueList {
			if issue.Title != title {
				continue
			}
			if issue.State != gitea.StateClosed {
				return issue, nil
			}
			if closedIssue == nil {
				closedIssue = issue
			}
		}

		if response == nil || response.NextPage == 0 {
			// Gitea's Link header indicates there is no next page.
			return closedIssue, nil
		}
		if response.NextPage <= opts.Page {
			return nil, fmt.Errorf("gitea returned a non-advancing issue page: current page %d, next page %d", opts.Page, response.NextPage)
		}
		opts.Page = response.NextPage
	}
}

// labelPageSize is the most items Gitea returns in one page by default.
const labelPageSize = 50

// getLabelIDsByNames returns the IDs of the labels, creating the ones the
// repository does not have.
func (i *Integration) getLabelIDsByNames(labels []string) ([]int64, error) {
	if len(labels) == 0 {
		return nil, nil
	}

	labelIDs, err := i.findLabelIDs(labels)
	if err != nil {
		return nil, err
	}

	ids := make([]int64, 0, len(labels))
	for _, label := range labels {
		labelID, ok := labelIDs[label]
		if !ok {
			newLabel, _, err := i.client.CreateLabel(i.options.ProjectOwner, i.options.ProjectName, gitea.CreateLabelOption{
				Name:        label,
				Color:       `#00aabb`,
				Description: label,
			})
			if err != nil {
				return nil, err
			}
			labelID = newLabel.ID
			labelIDs[label] = labelID
		}
		ids = append(ids, labelID)
	}

	return ids, nil
}

// findLabelIDs looks the names up in the labels of the repository, and leaves
// out the ones it does not find. It reads page by page because Gitea 1.26 and
// later answer a request for all labels (page 0) with the first page only.
func (i *Integration) findLabelIDs(names []string) (map[string]int64, error) {
	missing := make(map[string]struct{}, len(names))
	for _, name := range names {
		missing[name] = struct{}{}
	}

	found := make(map[string]int64, len(names))
	seen := make(map[int64]struct{})
	for page := 1; len(missing) > 0; page++ {
		pageLabels, _, err := i.client.ListRepoLabels(i.options.ProjectOwner, i.options.ProjectName, gitea.ListLabelsOptions{
			ListOptions: gitea.ListOptions{Page: page, PageSize: labelPageSize},
		})
		if err != nil {
			return nil, err
		}

		// The server may cap the page size below the requested one, so a short
		// page is not the end. A page without any new label is.
		seenBefore := len(seen)
		for _, label := range pageLabels {
			seen[label.ID] = struct{}{}
			if _, ok := missing[label.Name]; ok {
				found[label.Name] = label.ID
				delete(missing, label.Name)
			}
		}
		if len(seen) == seenBefore {
			break
		}
	}
	return found, nil
}

func (i *Integration) Name() string {
	return "gitea"
}
