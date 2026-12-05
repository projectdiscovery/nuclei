package servicenow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/projectdiscovery/retryablehttp-go"
)

const (
	defaultTable = "incident"
	// maxErrorBody is the most of an error response that is put in an error.
	maxErrorBody = 1024
	// maxResponseBody is the most of a successful response that is read.
	maxResponseBody = 4 << 20
	// summaryMaxLength is the length of the short_description field.
	summaryMaxLength = 160
)

// Integration is a client for the ServiceNow Table API.
type Integration struct {
	client  *http.Client
	options *Options
	baseURL string
}

// Options contains the configuration options for the ServiceNow issue tracker.
type Options struct {
	// InstanceURL is the url of the ServiceNow instance, such as
	// https://example.service-now.com
	InstanceURL string `yaml:"instance-url" validate:"required,url"`
	// Username is the user of basic authentication. It is used with Password.
	Username string `yaml:"username"`
	// Password is the password of Username.
	Password string `yaml:"password"`
	// Token is an OAuth access token, sent as a bearer token. It is used instead of
	// Username and Password when it is set.
	Token string `yaml:"token"`
	// Table is the table the records are created in. It defaults to incident.
	Table string `yaml:"table"`
	// Category (optional) is the category of the created record.
	Category string `yaml:"category"`
	// AssignmentGroup (optional) is the name or sys_id of the group the record is assigned to.
	AssignmentGroup string `yaml:"assignment-group"`
	// CallerID (optional) is the user name or sys_id of the caller of the record.
	CallerID string `yaml:"caller-id"`
	// SeverityAsPriority (optional) sets the impact and the urgency of the
	// record from the severity of the finding, which ServiceNow turns into the priority.
	SeverityAsPriority bool `yaml:"severity-as-priority"`
	// ExtraFields (optional) are more fields to set on the record, such as custom u_ fields.
	ExtraFields map[string]string `yaml:"extra-fields"`
	// AllowList contains a list of allowed events for this tracker
	AllowList *filters.Filter `yaml:"allow-list"`
	// DenyList contains a list of denied events for this tracker
	DenyList *filters.Filter `yaml:"deny-list"`
	// DuplicateIssueCheck (optional) adds a work note to an open record with the
	// same short description instead of creating a new record.
	DuplicateIssueCheck bool `yaml:"duplicate-issue-check"`

	HttpClient *retryablehttp.Client `yaml:"-"`
	OmitRaw    bool                  `yaml:"-"`
}

// New creates a new issue tracker integration client based on options.
func New(options *Options) (*Integration, error) {
	parsed, err := url.Parse(strings.TrimSpace(options.InstanceURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, errors.New("servicenow: instance-url must be an http or https url")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("servicenow: instance-url must not contain credentials, a query or a fragment")
	}
	if options.Token == "" && (options.Username == "" || options.Password == "") {
		return nil, errors.New("servicenow: set token, or username and password")
	}
	table := options.Table
	if table == "" {
		table = defaultTable
	}
	if strings.ContainsAny(table, "/?#% ") {
		return nil, errors.New("servicenow: table is not a valid table name")
	}
	opts := *options
	opts.Table = table

	client := &http.Client{Timeout: 30 * time.Second}
	if options.HttpClient != nil && options.HttpClient.HTTPClient != nil {
		client = options.HttpClient.HTTPClient
	}
	base := strings.TrimRight(parsed.String(), "/")
	return &Integration{client: client, options: &opts, baseURL: base}, nil
}

// record is the part of a Table API record that is read back.
type record struct {
	SysID  string `json:"sys_id"`
	Number string `json:"number"`
}

type tableResponse struct {
	Result json.RawMessage `json:"result"`
}

// CreateIssue creates a record in the table, or adds a work note to an open
// record of the same finding when duplicate checking is on.
func (i *Integration) CreateIssue(event *output.ResultEvent) (*filters.CreateIssueResponse, error) {
	summary := truncate(format.Summary(event), summaryMaxLength)
	description := format.CreateReportDescription(event, plainFormatter{}, i.options.OmitRaw)

	if i.options.DuplicateIssueCheck {
		existing, err := i.findOpenRecord(summary)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			if err := i.send(http.MethodPatch, i.recordURL(existing.SysID), map[string]any{"work_notes": description}, nil); err != nil {
				return nil, err
			}
			return i.response(existing), nil
		}
	}

	fields := map[string]any{
		"short_description": summary,
		"description":       description,
	}
	if i.options.Category != "" {
		fields["category"] = i.options.Category
	}
	if i.options.AssignmentGroup != "" {
		fields["assignment_group"] = i.options.AssignmentGroup
	}
	if i.options.CallerID != "" {
		fields["caller_id"] = i.options.CallerID
	}
	if i.options.SeverityAsPriority {
		level := priorityLevel(event.Info.SeverityHolder.Severity)
		fields["impact"] = level
		fields["urgency"] = level
	}
	// the named fields above win over extra fields of the same name
	for name, value := range i.options.ExtraFields {
		if _, set := fields[name]; !set {
			fields[name] = value
		}
	}

	var created record
	if err := i.send(http.MethodPost, i.tableURL(), fields, &created); err != nil {
		return nil, err
	}
	return i.response(&created), nil
}

// CloseIssue closes an issue in the tracker.
func (i *Integration) CloseIssue(_ *output.ResultEvent) error {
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

// Name returns the name of the tracker
func (i *Integration) Name() string {
	return "servicenow"
}

func (i *Integration) tableURL() string {
	return i.baseURL + "/api/now/table/" + i.options.Table
}

func (i *Integration) recordURL(sysID string) string {
	return i.tableURL() + "/" + url.PathEscape(sysID)
}

// response builds the tracker response, with the number of the record when the
// table has one, and a link that opens the record in the instance.
func (i *Integration) response(r *record) *filters.CreateIssueResponse {
	id := r.Number
	if id == "" {
		id = r.SysID
	}
	link := fmt.Sprintf("%s/nav_to.do?uri=%s", i.baseURL, url.QueryEscape(i.options.Table+".do?sys_id="+r.SysID))
	return &filters.CreateIssueResponse{IssueID: id, IssueURL: link}
}

// findOpenRecord returns the newest active record with exactly this short description.
func (i *Integration) findOpenRecord(summary string) (*record, error) {
	query := url.Values{}
	// ^ separates the terms of an encoded query, and ^^ stands for a literal one
	query.Set("sysparm_query", "active=true^short_description="+strings.ReplaceAll(summary, "^", "^^")+"^ORDERBYDESCsys_created_on")
	query.Set("sysparm_fields", "sys_id,number")
	query.Set("sysparm_limit", "1")

	var found []record
	if err := i.send(http.MethodGet, i.tableURL()+"?"+query.Encode(), nil, &found); err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, nil
	}
	return &found[0], nil
}

// send sends a Table API request and decodes the result of the response into out.
func (i *Integration) send(method, target string, body map[string]any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.Wrap(err, "could not encode servicenow request")
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		return errors.Wrap(err, "could not make servicenow request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if i.options.Token != "" {
		req.Header.Set("Authorization", "Bearer "+i.options.Token)
	} else {
		req.SetBasicAuth(i.options.Username, i.options.Password)
	}

	resp, err := i.client.Do(req)
	if err != nil {
		return errors.Wrap(err, "could not send servicenow request")
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= http.StatusMultipleChoices {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return fmt.Errorf("servicenow responded with %s: %s", resp.Status, strings.TrimSpace(string(snippet)))
	}
	if out == nil {
		return nil
	}
	var wrapped tableResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBody)).Decode(&wrapped); err != nil {
		return errors.Wrap(err, "could not decode servicenow response")
	}
	if err := json.Unmarshal(wrapped.Result, out); err != nil {
		return errors.Wrap(err, "could not decode servicenow result")
	}
	return nil
}

// priorityLevel maps a severity to the 1 (high) to 3 (low) scale of the impact
// and the urgency of a ServiceNow record.
func priorityLevel(s severity.Severity) string {
	switch s {
	case severity.Critical, severity.High:
		return "1"
	case severity.Medium:
		return "2"
	default:
		return "3"
	}
}

// truncate cuts s to at most limit bytes without splitting a character.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// plainFormatter writes the report as plain text, which is what the description
// of a ServiceNow record shows.
type plainFormatter struct{}

func (plainFormatter) MakeBold(text string) string { return text }

func (plainFormatter) CreateCodeBlock(title, content, _ string) string {
	return fmt.Sprintf("\n%s:\n%s\n", title, content)
}

func (plainFormatter) CreateTable(headers []string, rows [][]string) (string, error) {
	var b strings.Builder
	if len(headers) > 0 {
		b.WriteString(strings.Join(headers, " | "))
		b.WriteString("\n")
	}
	for _, row := range rows {
		b.WriteString(strings.Join(row, " | "))
		b.WriteString("\n")
	}
	return b.String(), nil
}

func (plainFormatter) CreateLink(title, link string) string {
	if title == "" || title == link {
		return link
	}
	return fmt.Sprintf("%s (%s)", title, link)
}

func (plainFormatter) CreateHorizontalLine() string {
	return "----------------------------------------\n"
}
