package pdcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/retryablehttp-go"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/projectdiscovery/utils/env"
	"github.com/projectdiscovery/utils/errkit"
	unitutils "github.com/projectdiscovery/utils/unit"
	updateutils "github.com/projectdiscovery/utils/update"
	urlutil "github.com/projectdiscovery/utils/url"
)

const (
	uploadEndpoint = "/v1/scans/import"
	appendEndpoint = "/v1/scans/%s/import"
	flushTimer     = time.Minute
	MaxChunkSize   = 4 * unitutils.Mega // 4 MB
	xidRe          = `^[a-z0-9]{20}$`
	teamIDHeader   = "X-Team-Id"
	NoneTeamID     = "none"
)

var (
	xidRegex               = regexp.MustCompile(xidRe)
	_        output.Writer = &UploadWriter{}
	// teamID if given
	TeamIDEnv = env.GetEnvOrDefault("PDCP_TEAM_ID", NoneTeamID)
)

// UploadWriter is a writer that uploads its output to pdcp
// server to enable web dashboard and more
type UploadWriter struct {
	*output.StandardWriter
	creds     *pdcpauth.PDCPCredentials
	uploadURL *url.URL
	client    *retryablehttp.Client
	cancel    context.CancelFunc
	done      chan struct{}
	mu        sync.Mutex
	scanID    string
	scanName  string
	counter   atomic.Int32
	uploaded  atomic.Int32
	reader    sync.WaitGroup
	closeOnce sync.Once
	// lossErr is the first error that made the writer give up on results
	lossErr   error
	uploadErr error
	TeamID    string
	Logger    *gologger.Logger
}

// UploadError reports scan results that did not reach the cloud.
type UploadError struct {
	// Uploaded is the number of results the server accepted.
	Uploaded int
	// Failed is the number of results that were not uploaded.
	Failed int
	// StatusCode is the HTTP status of the rejected upload, such as 401 for an
	// invalid API key. It is 0 when the server did not answer with an error.
	StatusCode int
	// Err is the first error that caused results to be lost.
	Err error
}

func (e *UploadError) Error() string {
	return fmt.Sprintf("%d of %d scan results were not uploaded to cloud: %v", e.Failed, e.Failed+e.Uploaded, e.Err)
}

func (e *UploadError) Unwrap() error {
	return e.Err
}

// statusError is returned when the server rejects an upload.
type statusError struct {
	code int
	url  string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("could not upload results got status code %v on %v", e.code, e.url)
}

// NewUploadWriter creates a new upload writer
func NewUploadWriter(ctx context.Context, logger *gologger.Logger, creds *pdcpauth.PDCPCredentials) (*UploadWriter, error) {
	if creds == nil {
		return nil, fmt.Errorf("no credentials provided")
	}
	u := &UploadWriter{
		creds:  creds,
		done:   make(chan struct{}, 1),
		TeamID: NoneTeamID,
		Logger: logger,
	}
	var err error
	reader, writer := io.Pipe()
	// create standard writer
	u.StandardWriter, err = output.NewWriter(
		output.WithWriter(writer),
		output.WithJson(true, true),
	)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create output writer")
	}
	tmp, err := urlutil.Parse(creds.Server)
	if err != nil {
		return nil, errkit.Wrap(err, "could not parse server url")
	}
	tmp.Path = uploadEndpoint
	tmp.Update()
	u.uploadURL = tmp.URL

	u.client = newUploadClient()

	// create context
	ctx, u.cancel = context.WithCancel(ctx)
	// start auto commit
	// upload every 1 minute or when buffer is full
	go u.autoCommit(ctx, reader)
	return u, nil
}

// newUploadClient returns the client for cloud uploads. The upload sends the
// API key and the scan results, so the client verifies the server certificate.
// The retryablehttp default clients skip verification.
func newUploadClient() *retryablehttp.Client {
	transport := retryablehttp.DefaultReusePooledTransport()
	// fastdialer DialTLS does not verify certificates, so net/http does the
	// TLS handshake over the fastdialer connection.
	transport.DialTLSContext = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	opts := retryablehttp.DefaultOptionsSingle
	opts.NoAdjustTimeout = true
	opts.Timeout = time.Duration(3) * time.Minute
	opts.HttpClient = &http.Client{Transport: transport}
	// a certificate error does not go away on retry
	defaultRetry := retryablehttp.DefaultRetryPolicy()
	opts.CheckRetry = func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return false, nil
		}
		return defaultRetry(ctx, resp, err)
	}
	return retryablehttp.NewClient(opts)
}

// SetScanID sets the scan id for the upload writer
func (u *UploadWriter) SetScanID(id string) error {
	if !xidRegex.MatchString(id) {
		u.Logger.Warning().Msgf("invalid asset id provided (unknown xid format): %s", id)
	}
	u.mu.Lock()
	u.scanID = id
	u.mu.Unlock()
	return nil
}

// SetScanName sets the scan name for the upload writer
func (u *UploadWriter) SetScanName(name string) {
	u.mu.Lock()
	u.scanName = name
	u.mu.Unlock()
}

func (u *UploadWriter) SetTeamID(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if id == "" {
		u.TeamID = NoneTeamID
	} else {
		u.TeamID = id
	}
}

func (u *UploadWriter) autoCommit(ctx context.Context, r *io.PipeReader) {
	reader := bufio.NewReader(r)
	ch := make(chan string, 4)

	// continuously read from the reader and send to channel
	u.reader.Add(1)
	go func() {
		defer u.reader.Done()
		defer func() {
			_ = r.Close()
		}()
		defer close(ch)
		for {
			data, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			u.counter.Add(1)
			select {
			case ch <- data:
			case <-ctx.Done():
				// the uploader is gone. Keep reading so writers of the
				// pipe never block on a reader that stopped, and drop
				// what is left. Dropped results stay in counter, so Close
				// reports them as not uploaded.
			}
		}
	}()

	// done is signalled once, after the final flush
	defer func() {
		// a cancelled context drops the results that were not read yet
		u.recordLoss(ctx.Err())
		u.done <- struct{}{}
		close(u.done)
	}()
	// temporary buffer to store the results
	buff := &bytes.Buffer{}
	// flush uploads the buffer. The buffer is empty after unless it fails.
	flush := func() error {
		if buff.Len() == 0 {
			return nil
		}
		if err := u.uploadChunk(buff); err != nil {
			u.Logger.Error().Msgf("Failed to upload scan results on cloud: %v", err)
			return err
		}
		return nil
	}
	ticker := time.NewTicker(flushTimer)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// flush before exit
			u.recordLoss(flush())
			return
		case <-ticker.C:
			// flush the buffer, a chunk that fails is kept and sent again
			_ = flush()
		case line, ok := <-ch:
			if !ok {
				u.recordLoss(flush())
				return
			}
			if buff.Len() > 0 && buff.Len()+len(line) > MaxChunkSize {
				// flush existing buffer, the line goes into the next chunk. The
				// upload client has already retried, so a chunk that still fails
				// is dropped: appending to it would grow it past MaxChunkSize
				// without bound while the server keeps refusing it.
				if err := flush(); err != nil {
					u.recordLoss(err)
					u.Logger.Error().Msgf("Dropping %d bytes of scan results that could not be uploaded", buff.Len())
					buff.Reset()
				}
			}
			buff.WriteString(line)
		}
	}
}

// uploadChunk uploads a chunk of data to the server
func (u *UploadWriter) uploadChunk(buff *bytes.Buffer) error {
	if err := u.upload(buff.Bytes()); err != nil {
		return errkit.Wrap(err, "could not upload chunk")
	}
	u.uploaded.Add(int32(bytes.Count(buff.Bytes(), []byte("\n"))))
	// if successful, reset the buffer
	buff.Reset()
	// log in verbose mode
	u.Logger.Warning().Msgf("Uploaded results chunk, you can view scan results at %v", getScanDashBoardURL(u.getScanID(), u.getTeamID()))
	return nil
}

func (u *UploadWriter) upload(data []byte) error {
	req, err := u.getRequest(data)
	if err != nil {
		return errkit.Wrap(err, "could not create upload request")
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return errkit.Wrap(err, "could not upload results")
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	bin, err := io.ReadAll(resp.Body)
	if err != nil {
		return errkit.Wrap(err, "could not get id from response")
	}
	if resp.StatusCode != http.StatusOK {
		return &statusError{code: resp.StatusCode, url: resp.Request.URL.String()}
	}
	var uploadResp uploadResponse
	if err := json.Unmarshal(bin, &uploadResp); err != nil {
		return errkit.Wrap(err, fmt.Sprintf("could not unmarshal response got %v", string(bin)))
	}
	if uploadResp.ID != "" {
		u.mu.Lock()
		if u.scanID == "" {
			u.scanID = uploadResp.ID
		}
		u.mu.Unlock()
	}
	return nil
}

// getRequest returns a new request for upload
// if scanID is not provided create new scan by uploading the data
// if scanID is provided append the data to existing scan
func (u *UploadWriter) getTeamID() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.TeamID
}

func (u *UploadWriter) getScanName() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.scanName
}

func (u *UploadWriter) getScanID() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.scanID
}

func (u *UploadWriter) getRequest(bin []byte) (*retryablehttp.Request, error) {
	var method, url string

	scanID := u.getScanID()
	if scanID == "" {
		u.uploadURL.Path = uploadEndpoint
		method = http.MethodPost
		url = u.uploadURL.String()
	} else {
		u.uploadURL.Path = fmt.Sprintf(appendEndpoint, scanID)
		method = http.MethodPatch
		url = u.uploadURL.String()
	}
	req, err := retryablehttp.NewRequest(method, url, bytes.NewReader(bin))
	if err != nil {
		return nil, errkit.Wrap(err, "could not create cloud upload request")
	}
	// add pdtm meta params
	req.Params.Merge(updateutils.GetpdtmParams(config.Version))
	// if it is upload endpoint also include name if it exists
	if scanName := u.getScanName(); scanName != "" && req.Path == uploadEndpoint {
		req.Params.Add("name", scanName)
	}
	req.Update()

	req.Header.Set(pdcpauth.ApiKeyHeaderName, u.creds.APIKey)
	if teamID := u.getTeamID(); teamID != NoneTeamID && teamID != "" {
		req.Header.Set(teamIDHeader, teamID)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// Close closes the upload writer. It closes the output pipe first so the
// uploader reads every result that was already written, uploads it and
// only then returns.
func (u *UploadWriter) Close() {
	u.StandardWriter.Close()
	<-u.done
	u.reader.Wait()
	u.cancel()
	u.closeOnce.Do(u.finish)
}

// UploadError returns an *UploadError when results were not uploaded. Close
// uploads the last results, so the outcome is known only after it: before
// Close it returns nil.
func (u *UploadWriter) UploadError() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.uploadErr
}

// recordLoss keeps the first error that made the writer give up on results.
func (u *UploadWriter) recordLoss(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lossErr == nil {
		u.lossErr = err
	}
}

// finish records and logs the outcome of the upload.
func (u *UploadWriter) finish() {
	uploaded, total := int(u.uploaded.Load()), int(u.counter.Load())
	scanID := u.getScanID()
	if failed := total - uploaded; failed > 0 {
		u.mu.Lock()
		uploadErr := &UploadError{Uploaded: uploaded, Failed: failed, Err: u.lossErr}
		var rejected *statusError
		if errors.As(u.lossErr, &rejected) {
			uploadErr.StatusCode = rejected.code
		}
		u.uploadErr = uploadErr
		u.mu.Unlock()
		u.Logger.Error().Msgf("%d of %d scan results were not uploaded to cloud", failed, total)
		if uploaded == 0 {
			return
		}
	}
	// if no scanid is generated no results were uploaded
	if scanID == "" {
		u.Logger.Verbose().Msgf("Scan results upload to cloud skipped, no results found to upload")
		return
	}
	u.Logger.Info().Msgf("%v Scan results uploaded to cloud, you can view scan results at %v", uploaded, getScanDashBoardURL(scanID, u.getTeamID()))
}
