package reporting

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/dedupe"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/csv"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/es"
	json_exporter "github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonexporter"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonl"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/mongo"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/pdf"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/sarif"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/splunk"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/tlsverify"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/gitea"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/github"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/gitlab"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/jira"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/linear"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/servicenow"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	"go.uber.org/multierr"
)

var (
	ErrReportingClientCreation = errors.New("could not create reporting client")
	ErrExportClientCreation    = errors.New("could not create exporting client")
)

// Tracker is an interface implemented by an issue tracker
type Tracker interface {
	// Name returns the name of the tracker
	Name() string
	// CreateIssue creates an issue in the tracker
	CreateIssue(event *output.ResultEvent) (*filters.CreateIssueResponse, error)
	// CloseIssue closes an issue in the tracker
	CloseIssue(event *output.ResultEvent) error
	// ShouldFilter reports whether this tracker wants the event: a tracker that
	// returns false is skipped, and every implementation returns true to keep
	// it. The name reads as the opposite, which is why the caller's condition
	// is easy to get wrong.
	ShouldFilter(event *output.ResultEvent) bool
}

// Exporter is an interface implemented by an issue exporter
type Exporter interface {
	// Close closes the exporter after operation
	Close() error
	// Export exports an issue to an exporter
	Export(event *output.ResultEvent) error
}

// ReportingClient is a client for nuclei issue tracking module
type ReportingClient struct {
	trackers  []Tracker
	exporters []Exporter
	options   *Options
	dedupe    *dedupe.Storage

	stats map[string]*IssueTrackerStats

	// trackerSlots bounds how many tracker calls are in flight at once. The
	// trackers of one result run in parallel, and the scan runs several results
	// at a time, so without a bound a scan with three trackers would open three
	// calls per executor at once. Nil means unbounded, for a client built
	// without New.
	trackerSlots chan struct{}
}

// maxConcurrentTrackerCalls bounds the tracker calls a reporting client keeps in
// flight, across every result it reports.
const maxConcurrentTrackerCalls = 16

type IssueTrackerStats struct {
	Created atomic.Int32
	Failed  atomic.Int32
}

// New creates a new nuclei issue tracker reporting client
func New(options *Options, db string, doNotDedupe bool) (Client, error) {
	client := &ReportingClient{
		options:      options,
		trackerSlots: make(chan struct{}, maxConcurrentTrackerCalls),
	}

	// The caller can pass the scan client, which skips TLS verification;
	// trackers and exporters send tokens and passwords, so they get a copy
	// that verifies certificates.
	if options.HttpClient != nil && options.HttpClient.HTTPClient != nil {
		if hc := tlsverify.Client(options.HttpClient.HTTPClient); hc != options.HttpClient.HTTPClient {
			opts := retryablehttp.DefaultOptionsSingle
			opts.Timeout = hc.Timeout // keep the caller's timeout, also when it is 0
			options.HttpClient = retryablehttp.NewWithHTTPClient(hc, opts)
		}
	}

	if options.GitHub != nil {
		options.GitHub.HttpClient = options.HttpClient
		options.GitHub.OmitRaw = options.OmitRaw
		tracker, err := github.New(options.GitHub)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.GitLab != nil {
		options.GitLab.HttpClient = options.HttpClient
		options.GitLab.OmitRaw = options.OmitRaw
		tracker, err := gitlab.New(options.GitLab)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.Gitea != nil {
		options.Gitea.HttpClient = options.HttpClient
		options.Gitea.OmitRaw = options.OmitRaw
		tracker, err := gitea.New(options.Gitea)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.Jira != nil {
		options.Jira.HttpClient = options.HttpClient
		options.Jira.OmitRaw = options.OmitRaw
		tracker, err := jira.New(options.Jira)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.Linear != nil {
		options.Linear.HttpClient = options.HttpClient
		options.Linear.OmitRaw = options.OmitRaw
		tracker, err := linear.New(options.Linear)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.ServiceNow != nil {
		options.ServiceNow.HttpClient = options.HttpClient
		options.ServiceNow.OmitRaw = options.OmitRaw
		tracker, err := servicenow.New(options.ServiceNow)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create reporting client: %v", ErrReportingClientCreation)
		}
		client.trackers = append(client.trackers, tracker)
	}
	if options.MarkdownExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.MarkdownExporter.OmitRaw = options.MarkdownExporter.OmitRaw || options.OmitRaw
		exporter, err := markdown.New(options.MarkdownExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.SarifExporter != nil {
		options.SarifExporter.OmitRaw = options.SarifExporter.OmitRaw || options.OmitRaw
		exporter, err := sarif.New(options.SarifExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.JSONExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.JSONExporter.OmitRaw = options.JSONExporter.OmitRaw || options.OmitRaw
		exporter, err := json_exporter.New(options.JSONExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.JSONLExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.JSONLExporter.OmitRaw = options.JSONLExporter.OmitRaw || options.OmitRaw
		exporter, err := jsonl.New(options.JSONLExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.CSVExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.CSVExporter.OmitRaw = options.CSVExporter.OmitRaw || options.OmitRaw
		exporter, err := csv.New(options.CSVExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.PDFExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.PDFExporter.OmitRaw = options.PDFExporter.OmitRaw || options.OmitRaw
		exporter, err := pdf.New(options.PDFExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.ElasticsearchExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.ElasticsearchExporter.OmitRaw = options.ElasticsearchExporter.OmitRaw || options.OmitRaw
		options.ElasticsearchExporter.HttpClient = options.HttpClient
		options.ElasticsearchExporter.ExecutionId = options.ExecutionId
		exporter, err := es.New(options.ElasticsearchExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.SplunkExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.SplunkExporter.OmitRaw = options.SplunkExporter.OmitRaw || options.OmitRaw
		options.SplunkExporter.HttpClient = options.HttpClient
		options.SplunkExporter.ExecutionId = options.ExecutionId
		exporter, err := splunk.New(options.SplunkExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}
	if options.MongoDBExporter != nil {
		// -or on the command line reaches every exporter, whether the
		// exporter was configured on the command line or in the report
		// config file.
		options.MongoDBExporter.OmitRaw = options.MongoDBExporter.OmitRaw || options.OmitRaw
		exporter, err := mongo.New(options.MongoDBExporter)
		if err != nil {
			return nil, errkit.Wrapf(err, "could not create export client: %v", ErrExportClientCreation)
		}
		client.exporters = append(client.exporters, exporter)
	}

	if doNotDedupe {
		return client, nil
	}

	client.stats = make(map[string]*IssueTrackerStats)
	for _, tracker := range client.trackers {
		trackerName := tracker.Name()

		client.stats[trackerName] = &IssueTrackerStats{
			Created: atomic.Int32{},
			Failed:  atomic.Int32{},
		}
	}

	if db != "" || len(client.trackers) > 0 || len(client.exporters) > 0 {
		storage, err := dedupe.New(db)
		if err != nil {
			return nil, err
		}
		client.dedupe = storage
	}
	return client, nil
}

// CreateConfigIfNotExists creates report-config if it doesn't exist
func CreateConfigIfNotExists() error {
	reportingConfig := config.DefaultConfig.GetReportingConfigFilePath()

	if fileutil.FileExists(reportingConfig) {
		return nil
	}
	values := stringslice.StringSlice{Value: []string{}}

	options := &Options{
		AllowList:             &filters.Filter{Tags: values},
		DenyList:              &filters.Filter{Tags: values},
		GitHub:                &github.Options{},
		GitLab:                &gitlab.Options{},
		Gitea:                 &gitea.Options{},
		Jira:                  &jira.Options{},
		Linear:                &linear.Options{},
		ServiceNow:            &servicenow.Options{},
		MarkdownExporter:      &markdown.Options{},
		SarifExporter:         &sarif.Options{},
		ElasticsearchExporter: &es.Options{},
		SplunkExporter:        &splunk.Options{},
		JSONExporter:          &json_exporter.Options{},
		JSONLExporter:         &jsonl.Options{},
		CSVExporter:           &csv.Options{},
		PDFExporter:           &pdf.Options{},
		MongoDBExporter:       &mongo.Options{},
	}
	reportingFile, err := os.Create(reportingConfig)
	if err != nil {
		return errkit.Wrap(err, "could not create config file")
	}
	defer func() {
		_ = reportingFile.Close()
	}()

	err = yaml.NewEncoder(reportingFile).Encode(options)
	return err
}

// RegisterTracker registers a custom tracker to the reporter
func (c *ReportingClient) RegisterTracker(tracker Tracker) {
	c.trackers = append(c.trackers, tracker)
}

// RegisterExporter registers a custom exporter to the reporter
func (c *ReportingClient) RegisterExporter(exporter Exporter) {
	c.exporters = append(c.exporters, exporter)
}

// Close closes the issue tracker reporting client
func (c *ReportingClient) Close() {
	// If we have stats for the trackers, print them
	if len(c.stats) > 0 {
		for _, tracker := range c.trackers {
			trackerName := tracker.Name()

			if stats, ok := c.stats[trackerName]; ok {
				created := stats.Created.Load()
				if created == 0 {
					continue
				}
				var msgBuilder strings.Builder
				fmt.Fprintf(&msgBuilder, "%d %s tickets created successfully", created, trackerName)
				failed := stats.Failed.Load()
				if failed > 0 {
					fmt.Fprintf(&msgBuilder, ", %d failed", failed)
				}
				gologger.Info().Msgf("%v", msgBuilder.String())
			}
		}
	}

	if c.dedupe != nil {
		c.dedupe.Close()
	}
	// Several exporters (json, jsonl, sarif) write their file here, so a
	// failure at this point is a lost report and has to reach the user.
	for _, exporter := range c.exporters {
		if err := exporter.Close(); err != nil {
			gologger.Error().Msgf("Could not finalize %T report: %s", exporter, err)
		}
	}
}

// CreateIssue creates an issue in the tracker
func (c *ReportingClient) CreateIssue(event *output.ResultEvent) error {
	// process global allow/deny list
	if c.options.AllowList != nil && !c.options.AllowList.GetMatch(event) {
		return nil
	}
	if c.options.DenyList != nil && c.options.DenyList.GetMatch(event) {
		return nil
	}

	if c.options.ValidatorCallback != nil && !c.options.ValidatorCallback(event) {
		return nil
	}

	var err error
	unique := true
	if c.dedupe != nil {
		unique, err = c.dedupe.Index(event)
	}
	if unique {
		event.IssueTrackers = make(map[string]output.IssueTrackerMetadata)

		// The trackers of one result are independent, and each of them is a
		// network call to a different service. Reporting them one after the
		// other made a result wait for the sum of every tracker's latency, in
		// the goroutine that found it. They run together now, and the number in
		// flight is bounded so a scan with several trackers does not open a
		// call per tracker per executor.
		var (
			mu   sync.Mutex
			wg   sync.WaitGroup
			errs []error
		)
		for _, tracker := range c.trackers {
			// process tracker specific allow/deny list
			if !tracker.ShouldFilter(event) {
				continue
			}

			wg.Add(1)
			go func(tracker Tracker) {
				defer wg.Done()

				if c.trackerSlots != nil {
					c.trackerSlots <- struct{}{}
					defer func() { <-c.trackerSlots }()
				}

				trackerName := tracker.Name()
				reportData, trackerErr := tracker.CreateIssue(event)

				mu.Lock()
				defer mu.Unlock()

				stats, statsOk := c.stats[trackerName]
				if trackerErr != nil {
					if statsOk {
						_ = stats.Failed.Add(1)
					}
					errs = append(errs, trackerErr)
					return
				}
				if statsOk {
					_ = stats.Created.Add(1)
				}

				event.IssueTrackers[trackerName] = output.IssueTrackerMetadata{
					IssueID:  reportData.IssueID,
					IssueURL: reportData.IssueURL,
				}
			}(tracker)
		}
		wg.Wait()
		// The dedupe error is kept: it says a result could not be recorded as
		// seen, which is why the same issue may be reported twice.
		if err != nil {
			errs = append([]error{err}, errs...)
		}
		err = multierr.Combine(errs...)

		for _, exporter := range c.exporters {
			if exportErr := exporter.Export(event); exportErr != nil {
				err = multierr.Append(err, exportErr)
			}
		}
	}
	return err
}

// CloseIssue closes an issue in the tracker
func (c *ReportingClient) CloseIssue(event *output.ResultEvent) error {
	var err error
	// a failing tracker must not leave the issue open on the trackers after it
	for _, tracker := range c.trackers {
		if !tracker.ShouldFilter(event) {
			continue
		}
		if closeErr := tracker.CloseIssue(event); closeErr != nil {
			err = multierr.Append(err, closeErr)
		}
	}
	return err
}

func (c *ReportingClient) GetReportingOptions() *Options {
	return c.options
}

func (c *ReportingClient) Clear() {
	if c.dedupe != nil {
		c.dedupe.Clear()
	}
}
