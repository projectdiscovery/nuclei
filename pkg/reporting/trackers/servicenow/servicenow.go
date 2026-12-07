package servicenow

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/format"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/segmentio/ksuid"
)

const (
	defaultTable = "incident"
	// maxErrorBody is the most of an error response that is put in an error.
	maxErrorBody = 1024
	// maxResponseBody is the most of a successful response that is read.
	maxResponseBody = 4 << 20
	// maxDuplicateCandidates is how many active records with the same
	// correlation id are read to find one that matches exactly.
	maxDuplicateCandidates = 10
	// maxReferenceCandidates is how many records are read when a group or user
	// name is resolved. The instance compares names loosely, so a name can match
	// several records and the exact one must not be cut off by a small limit.
	maxReferenceCandidates = 50
	// summaryMaxLength is the length of the short_description field.
	summaryMaxLength = 160
)

// sysIDPattern matches a sys_id, which is 32 hexadecimal characters.
var sysIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// Integration is a client for the ServiceNow Table API.
type Integration struct {
	client  *http.Client
	options *Options
	baseURL string

	mu       sync.Mutex
	resolved map[string]string
	// createMu serializes the duplicate check with the create that follows it,
	// so findings reported at the same time do not each find nothing and each
	// create a record. It is only taken when DuplicateIssueCheck is on.
	createMu sync.Mutex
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
	// DuplicateIssueCheck (optional) adds a work note to an open record of the
	// same finding, found by its correlation id, instead of creating a new record.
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
	// ForceQuery is a trailing "?" with nothing after it, and a trailing "#" leaves no fragment to see
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(options.InstanceURL, "?#") {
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
	return &Integration{client: client, options: &opts, baseURL: base, resolved: map[string]string{}}, nil
}

// record is the part of a Table API record that is read back.
type record struct {
	SysID            string `json:"sys_id"`
	Number           string `json:"number"`
	ShortDescription string `json:"short_description,omitempty"`
	CorrelationID    string `json:"correlation_id,omitempty"`
}

type tableResponse struct {
	Result json.RawMessage `json:"result"`
}

// CreateIssue creates a record in the table, or adds a work note to an open
// record of the same finding when duplicate checking is on.
func (i *Integration) CreateIssue(event *output.ResultEvent) (*filters.CreateIssueResponse, error) {
	summary := truncate(format.Summary(event), summaryMaxLength)
	description := format.CreateReportDescription(event, plainFormatter{}, i.options.OmitRaw)

	var assignmentGroup, callerID, correlationID string
	if i.options.AssignmentGroup != "" {
		id, err := i.resolveReference("sys_user_group", "name", i.options.AssignmentGroup)
		if err != nil {
			return nil, errors.Wrap(err, "could not resolve assignment-group")
		}
		assignmentGroup = id
	}
	if i.options.CallerID != "" {
		id, err := i.resolveReference("sys_user", "user_name", i.options.CallerID)
		if err != nil {
			return nil, errors.Wrap(err, "could not resolve caller-id")
		}
		callerID = id
	}

	if i.options.DuplicateIssueCheck {
		i.createMu.Lock()
		defer i.createMu.Unlock()
		correlationID = correlationKey(event)
		existing, err := i.findOpenRecord(correlationID, assignmentGroup)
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
	if correlationID != "" {
		fields["correlation_id"] = correlationID
	}
	if i.options.Category != "" {
		fields["category"] = i.options.Category
	}
	if assignmentGroup != "" {
		fields["assignment_group"] = assignmentGroup
	}
	if callerID != "" {
		fields["caller_id"] = callerID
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

// resolveReference turns the name of a group or a user into its sys_id, which is
// what a reference field takes. A value that already is a sys_id is used as is.
func (i *Integration) resolveReference(table, nameField, value string) (string, error) {
	value = strings.TrimSpace(value)
	if sysIDPattern.MatchString(value) {
		return value, nil
	}
	// A value that starts with "javascript:" is run as a script by the instance
	// when it is used in an encoded query, and can select a different record.
	// The data: and vbscript: schemes are refused alongside it.
	lowered := strings.ToLower(value)
	if strings.HasPrefix(lowered, "javascript:") || strings.HasPrefix(lowered, "data:") || strings.HasPrefix(lowered, "vbscript:") {
		return "", fmt.Errorf("the %s %q must not start with a javascript:, data: or vbscript: scheme", table, value)
	}
	key := table + "/" + value
	i.mu.Lock()
	id, ok := i.resolved[key]
	i.mu.Unlock()
	if ok {
		return id, nil
	}

	query := url.Values{}
	query.Set("sysparm_query", nameField+"="+escapeQueryValue(value))
	query.Set("sysparm_fields", "sys_id,"+nameField)
	query.Set("sysparm_limit", fmt.Sprint(maxReferenceCandidates))

	var candidates []map[string]any
	if err := i.send(http.MethodGet, i.baseURL+"/api/now/table/"+table+"?"+query.Encode(), nil, &candidates); err != nil {
		return "", err
	}
	// A full page means more records may match than were read, and an exact
	// match, or a second one, could be among those not read.
	if len(candidates) >= maxReferenceCandidates {
		return "", fmt.Errorf("%d or more %s records match %q, use its sys_id", maxReferenceCandidates, table, value)
	}
	// The instance compares names loosely, so keep only the records whose name
	// is exactly the one asked for.
	var found []record
	for _, candidate := range candidates {
		if name, _ := candidate[nameField].(string); name == value {
			sysID, _ := candidate["sys_id"].(string)
			found = append(found, record{SysID: sysID})
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("no %s named %q", table, value)
	case 1:
	default:
		return "", fmt.Errorf("more than one %s named %q, use its sys_id", table, value)
	}
	i.mu.Lock()
	i.resolved[key] = found[0].SysID
	i.mu.Unlock()
	return found[0].SysID, nil
}

// escapeQueryValue escapes a value for an encoded query. ^ separates the terms
// of an encoded query, and ^^ stands for a literal one.
func escapeQueryValue(v string) string {
	return strings.ReplaceAll(v, "^", "^^")
}

// correlationKey is the stable identity of a finding: the template (with its
// matcher and extractor), the host and the matched URL. Without a matched URL
// the key falls back to the host alone. It is stored in the correlation_id
// field, so the duplicate search does not depend on the short description,
// which is cut to summaryMaxLength and can be the same for different targets.
func correlationKey(event *output.ResultEvent) string {
	identity := format.GetMatchedTemplateName(event) + "\x00" + event.Host
	if matched := stableMatched(event.Matched); matched != "" {
		identity += "\x00" + matched
	}
	sum := sha256.Sum256([]byte(identity))
	return "nuclei:" + hex.EncodeToString(sum[:])
}

// wordPattern finds each run of letters and digits in a path. A {{randstr}}
// value is one such run, whole or set off from the rest by a separator.
var wordPattern = regexp.MustCompile(`[0-9A-Za-z]+`)

// generatedValueWindow is how far from now the time inside a ksuid can be for it
// to count as a value generated by a template load.
const (
	generatedValueWindow = 30 * 24 * time.Hour
	// generatedValueLength is the length of a ksuid in text.
	generatedValueLength = 27
)

// isGeneratedValue reports whether v is a ksuid made recently, as {{randstr}}
// makes on each template load. A 27 character value with any other time inside
// it is left alone, so ordinary identifiers stay different from each other.
func isGeneratedValue(v string) bool {
	id, err := ksuid.Parse(v)
	if err != nil {
		return false
	}
	age := time.Since(id.Time())
	return age > -generatedValueWindow && age < generatedValueWindow
}

// stableMatched drops the query string and the fragment of a matched URL, and
// replaces a recently generated {{randstr}} value in the path. Such a value
// changes on every template load, and would give the same finding a new key on
// every scan. The scheme, host and the rest of the path still tell different
// endpoints apart. A value that is not a URL is used as it is.
func stableMatched(matched string) string {
	parsed, err := url.Parse(matched)
	if err != nil || parsed.Host == "" {
		return matched
	}
	path := wordPattern.ReplaceAllStringFunc(parsed.EscapedPath(), func(word string) string {
		if len(word) == generatedValueLength && isGeneratedValue(word) {
			return "{generated}"
		}
		return word
	})
	return parsed.Scheme + "://" + parsed.Host + path
}

// findOpenRecord returns the newest active record that has exactly this
// correlation id, in the assignment group when one is set. The query compares
// without regard to case and may be loose, so the match is checked here.
func (i *Integration) findOpenRecord(correlationID, assignmentGroup string) (*record, error) {
	terms := "active=true^correlation_id=" + escapeQueryValue(correlationID)
	if assignmentGroup != "" {
		terms += "^assignment_group=" + assignmentGroup
	}
	query := url.Values{}
	query.Set("sysparm_query", terms+"^ORDERBYDESCsys_created_on")
	query.Set("sysparm_fields", "sys_id,number,correlation_id")
	query.Set("sysparm_limit", fmt.Sprint(maxDuplicateCandidates))

	var found []record
	if err := i.send(http.MethodGet, i.tableURL()+"?"+query.Encode(), nil, &found); err != nil {
		return nil, err
	}
	for idx := range found {
		if found[idx].CorrelationID == correlationID {
			return &found[idx], nil
		}
	}
	return nil, nil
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
