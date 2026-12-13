package splunk

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
)

// Options contains necessary options required for splunk communication
type Options struct {
	// Host is the hostname and port of the splunk instance
	Host string `yaml:"host" validate:"required"`
	Port int    `yaml:"port" validate:"gte=0,lte=65535"`
	// SSL (optional) enables ssl for splunk connection
	SSL bool `yaml:"ssl"`
	// SSLVerification (optional) disables SSL verification for splunk
	SSLVerification bool `yaml:"ssl-verification"`
	// Token for HEC instance
	Token     string `yaml:"token"  validate:"required"`
	IndexName string `yaml:"index-name"  validate:"required"`
	// OmitRaw excludes the Request and Response from the results (helps with filesize)
	OmitRaw bool `yaml:"omit-raw"`

	HttpClient  *retryablehttp.Client `yaml:"-"`
	ExecutionId string                `yaml:"-"`
}

type data struct {
	Event *output.ResultEvent `json:"event"`
}

// Exporter type for splunk
type Exporter struct {
	url            string
	authentication string
	splunk         *http.Client
	omitRaw        bool
}

// New creates and returns a new exporter for splunk
func New(option *Options) (*Exporter, error) {
	var ei *Exporter

	dialers := protocolstate.GetDialersWithId(option.ExecutionId)
	if dialers == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", option.ExecutionId)
	}

	var client *http.Client
	if option.HttpClient != nil {
		client = option.HttpClient.HTTPClient
	} else {
		client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				// No DialTLSContext: fastdialer DialTLS ignores TLSClientConfig and
				// skips verification; net/http does the handshake with TLSClientConfig.
				DialContext:     dialers.Fastdialer.Dial,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: option.SSLVerification},
			},
		}
	}

	// preparing url for splunk
	scheme := "http://"
	if option.SSL {
		scheme = "https://"
	}

	// Authentication header for HEC
	authentication := "Splunk " + option.Token

	// add HEC endpoint, index, source, sourcetype
	addr := option.Host
	bracketed := len(addr) > 2 && addr[0] == '[' && addr[len(addr)-1] == ']'
	if option.Port > 0 {
		// a Host may already carry brackets around an IPv6 literal, and
		// JoinHostPort adds them back
		if bracketed {
			addr = addr[1 : len(addr)-1]
		}
		addr = net.JoinHostPort(addr, fmt.Sprint(option.Port))
	} else if ip := net.ParseIP(addr); !bracketed && ip != nil && strings.Contains(addr, ":") {
		// a bare IPv6 literal needs brackets in a URL
		addr = "[" + addr + "]"
	}
	base_url := fmt.Sprintf("%s%s", scheme, addr)
	sourcetype := "nuclei:splunk-hec:exporter:json"
	query := url.Values{}
	query.Set("index", option.IndexName)
	query.Set("sourcetype", sourcetype)
	query.Set("source", base_url)
	eventURL := fmt.Sprintf("%s/services/collector/event?%s", base_url, query.Encode())

	ei = &Exporter{
		url:            eventURL,
		authentication: authentication,
		splunk:         client,
	}
	ei.omitRaw = option.OmitRaw

	return ei, nil
}

// Export exports a passed result event to Splunk
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	// Work on a copy: every exporter is handed the same event.
	sent := *event
	if exporter.omitRaw {
		sent.Request = ""
		sent.Response = ""
		sent.CURLCommand = ""
	}

	// creating a request
	d := data{Event: &sent}
	b, err := json.Marshal(&d)
	if err != nil {
		return err
	}

	// a bytes reader sets Content-Length and GetBody, so the event is not sent chunked
	req, err := http.NewRequest(http.MethodPost, exporter.url, bytes.NewReader(b))
	if err != nil {
		return errors.Wrap(err, "could not make request")
	}
	if len(exporter.authentication) > 0 {
		req.Header.Add("Authorization", exporter.authentication)
	}
	userAgent := useragent.PickRandom()
	req.Header.Set("User-Agent", userAgent.Raw)
	req.Header.Add("Content-Type", "application/json")

	res, err := exporter.splunk.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = res.Body.Close()
	}()

	b, err = io.ReadAll(res.Body)
	if err != nil {
		return errors.New(err.Error() + "error thrown by splunk " + string(b))
	}
	if res.StatusCode >= http.StatusMultipleChoices {
		return errors.New("splunk responded with an error: " + string(b))
	}
	return nil
}

// Close closes the exporter after operation
func (exporter *Exporter) Close() error {
	return nil
}
