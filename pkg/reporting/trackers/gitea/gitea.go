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
	// baseURL is the Gitea root the client talks to, without a trailing slash.
	// It builds the page address of an issue when the API response carries no
	// html_url of its own.
	baseURL string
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

	return &Integration{client: git, options: options, baseURL: strings.TrimSuffix(remote, "/")}, nil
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
			IssueURL: i.issuePageURL(createdIssue),
		}, nil
	}

	// a finding that comes back after its issue was closed is a finding that is
	// still there: the comment alone would leave the issue closed and the result
	// easy to miss, which is what the github and gitlab trackers reopen for
	if issue.State == gitea.StateClosed {
		open := gitea.StateOpen
		if _, _, err := i.client.EditIssue(i.options.ProjectOwner, i.options.ProjectName, issue.Index, gitea.EditIssueOption{State: &open}); err != nil {
			return nil, errors.Wrap(err, "could not reopen the closed issue")
		}
	}

	_, _, err = i.client.CreateIssueComment(i.options.ProjectOwner, i.options.ProjectName, issue.Index, gitea.CreateIssueCommentOption{
		Body: description,
	})
	if err != nil {
		return nil, err
	}
	return &filters.CreateIssueResponse{
		IssueID:  strconv.FormatInt(issue.Index, 10),
		IssueURL: i.issuePageURL(issue),
	}, nil
}

// issuePageURL is the address a user opens an issue at. The API response's url
// field points at the JSON endpoint under /api/v1, so the page address comes
// from html_url, or from the repository and the issue number when the response
// leaves it out.
func (i *Integration) issuePageURL(issue *gitea.Issue) string {
	if issue.HTMLURL != "" {
		return issue.HTMLURL
	}
	return fmt.Sprintf("%s/%s/%s/issues/%d", i.baseURL, i.options.ProjectOwner, i.options.ProjectName, issue.Index)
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

// findIssueByTitle searches every linked issue page for an exact title match.
func (i *Integration) findIssueByTitle(title string) (*gitea.Issue, error) {
	// Fetch issues in pages to ensure older issues are also checked for duplicates.
	pageSize := i.options.DuplicateIssuePageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	maxPages := i.options.DuplicateIssueMaxPages

	opts := gitea.ListIssueOption{
		State: "all",
		ListOptions: gitea.ListOptions{
			Page:     1,
			PageSize: pageSize,
		},
	}

	for {
		if maxPages > 0 && opts.Page > maxPages {
			return nil, nil
		}

		issueList, response, err := i.client.ListRepoIssues(i.options.ProjectOwner, i.options.ProjectName, opts)
		if err != nil {
			return nil, err
		}

		for _, issue := range issueList {
			if issue.Title == title {
				return issue, nil
			}
		}

		if response == nil || response.NextPage == 0 {
			// Gitea's Link header indicates there is no next page.
			return nil, nil
		}
		if response.NextPage <= opts.Page {
			return nil, fmt.Errorf("gitea returned a non-advancing issue page: current page %d, next page %d", opts.Page, response.NextPage)
		}
		opts.Page = response.NextPage
	}
}

func (i *Integration) getLabelIDsByNames(labels []string) ([]int64, error) {

	var ids []int64

	existingLabels, err := i.listRepoLabels()
	if err != nil {
		return nil, err
	}

	getLabel := func(name string) int64 {
		for _, existingLabel := range existingLabels {
			if existingLabel.Name == name {
				return existingLabel.ID
			}
		}
		return -1
	}

	for _, label := range labels {
		labelID := getLabel(label)
		if labelID == -1 {
			newLabel, _, err := i.client.CreateLabel(i.options.ProjectOwner, i.options.ProjectName, gitea.CreateLabelOption{
				Name:        label,
				Color:       `#00aabb`,
				Description: label,
			})
			if err != nil {
				return nil, err
			}

			ids = append(ids, newLabel.ID)
		} else {
			ids = append(ids, labelID)
		}
	}

	return ids, nil
}

// labelPageSize is the page size asked for when reading the repository's
// labels. Gitea caps a page at its own MAX_RESPONSE_ITEMS and returns no more
// than that, so the read walks the pages until one comes back short.
const labelPageSize = 50

// maxLabelPages bounds the walk so a server that answers every page full
// cannot keep it running.
const maxLabelPages = 200

// listRepoLabels reads every label of the repository. Asking for page -1 asked
// the server for its first page only, so a repository with more labels than one
// page returned a label that exists as missing, and the tracker created it
// again on every report.
func (i *Integration) listRepoLabels() ([]*gitea.Label, error) {
	var labels []*gitea.Label
	for page := 1; ; page++ {
		pageLabels, response, err := i.client.ListRepoLabels(i.options.ProjectOwner, i.options.ProjectName, gitea.ListLabelsOptions{
			ListOptions: gitea.ListOptions{Page: page, PageSize: labelPageSize},
		})
		if err != nil {
			return nil, err
		}
		labels = append(labels, pageLabels...)
		// a page that came back short is the last one: Gitea answers with the
		// page size it allows, and the walk stops on the first short page
		if len(pageLabels) < labelPageSize {
			return labels, nil
		}
		if response != nil && response.NextPage > page {
			page = response.NextPage
		}
		if page >= maxLabelPages {
			return labels, nil
		}
	}
}

func (i *Integration) Name() string {
	return "gitea"
}
