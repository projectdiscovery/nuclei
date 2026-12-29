package contextargs

import (
	"bytes"
	"crypto/md5"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/utils/conversion"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/segmentio/ksuid"
)

// parseTarget parses input like urlutil.Parse. The scheme is case-insensitive,
// but the parser refuses "HTTP://host", so such an input is parsed again with
// a lower-case scheme, and keeps the original error if that fails too.
func parseTarget(input string) (*urlutil.URL, error) {
	parsed, err := urlutil.Parse(input)
	if err == nil {
		return parsed, nil
	}
	if lowered, ok := lowerCaseScheme(input); ok {
		if reparsed, reparseErr := urlutil.Parse(lowered); reparseErr == nil {
			return reparsed, nil
		}
	}
	return nil, err
}

// parseAbsoluteTarget is parseTarget for urlutil.ParseAbsoluteURL.
func parseAbsoluteTarget(input string) (*urlutil.URL, error) {
	parsed, err := urlutil.ParseAbsoluteURL(input, false)
	if err == nil {
		return parsed, nil
	}
	if lowered, ok := lowerCaseScheme(input); ok {
		if reparsed, reparseErr := urlutil.ParseAbsoluteURL(lowered, false); reparseErr == nil {
			return reparsed, nil
		}
	}
	return nil, err
}

// lowerCaseScheme returns input with a lower-case scheme, and whether it had a
// scheme that was not lower case.
func lowerCaseScheme(input string) (string, bool) {
	idx := strings.Index(input, "://")
	if idx <= 0 {
		return input, false
	}
	scheme := input[:idx]
	lower := strings.ToLower(scheme)
	if scheme == lower {
		return input, false
	}
	return lower + input[idx:], true
}

// MetaInput represents a target with metadata (TODO: replace with https://github.com/projectdiscovery/metainput)
type MetaInput struct {
	// Input represent the target
	Input string `json:"input,omitempty"`
	// CustomIP to use for connection
	CustomIP string `json:"customIP,omitempty"`
	// hash of the input
	hash string `json:"-"`

	// ReqResp is the raw request for the input
	ReqResp *types.RequestResponse `json:"raw-request,omitempty"`

	mu *sync.Mutex
}

func NewMetaInput() *MetaInput {
	return &MetaInput{mu: &sync.Mutex{}}
}

func (metaInput *MetaInput) marshalToBuffer() (bytes.Buffer, error) {
	var b bytes.Buffer
	err := json.NewEncoder(&b).Encode(metaInput)
	return b, err
}

// Target returns the target of the metainput
func (metaInput *MetaInput) Target() string {
	if metaInput.ReqResp != nil && metaInput.ReqResp.URL.URL != nil {
		return metaInput.ReqResp.URL.String()
	}
	return metaInput.Input
}

// URL returns request url
func (metaInput *MetaInput) URL() (*urlutil.URL, error) {
	instance, err := parseAbsoluteTarget(metaInput.Target())
	if err != nil {
		return nil, err
	}
	return instance, nil
}

// Hostname returns the hostname of the target without the port, or an empty
// string when the target cannot be parsed.
func (metaInput *MetaInput) Hostname() string {
	target, err := parseTarget(metaInput.Target())
	if err != nil {
		return ""
	}
	return target.Hostname()
}

// Port returns the port of the target. A portless http or https input takes the
// port its scheme implies, the same one Address uses, so a template that builds
// an address as {{Host}}:{{Port}} never dials an empty port (#8738).
func (metaInput *MetaInput) Port() string {
	target, err := parseAbsoluteTarget(metaInput.Input)
	if err != nil {
		return ""
	}
	if port := target.Port(); port != "" {
		return port
	}
	return defaultPortForScheme(target.Scheme)
}

// defaultPortForScheme returns the port an http or https scheme implies, and an
// empty string for any other scheme or for none at all.
func defaultPortForScheme(scheme string) string {
	switch strings.ToLower(scheme) {
	case urlutil.HTTP:
		return "80"
	case urlutil.HTTPS:
		return "443"
	default:
		return ""
	}
}

// Address return the remote address of target
// Note: it does not resolve the domain to ip
// it is meant to be used by hosterrorsCache if invalid metainput
// is provided then it uses a random ksuid as hostname to avoid skipping valid targets
func (metaInput *MetaInput) Address() string {
	var hostname, port string
	target, err := parseAbsoluteTarget(metaInput.Target())
	if err != nil {
		if metaInput.CustomIP == "" {
			// since this is used in hosterrorscache we add a random id
			// which will never be used to avoid skipping valid targets
			hostname = fmt.Sprintf("invalid-%s", ksuid.New().String())
		}
	} else {
		hostname = target.Hostname()
		port = target.Port()
		if port == "" {
			switch target.Scheme {
			case urlutil.HTTP:
				port = "80"
			case urlutil.HTTPS:
				port = "443"
			default:
				port = "80"
			}
		}
	}
	if metaInput.CustomIP != "" {
		hostname = metaInput.CustomIP
	}
	if port == "" {
		if strings.HasPrefix(hostname, "http://") {
			port = "80"
		} else if strings.HasPrefix(hostname, "https://") {
			port = "443"
		}
	}
	return net.JoinHostPort(hostname, port)
}

// ID returns a unique id/hash for metainput
func (metaInput *MetaInput) ID() string {
	if metaInput.CustomIP != "" {
		return fmt.Sprintf("%s-%s", metaInput.Input, metaInput.CustomIP)
	}
	if metaInput.ReqResp != nil {
		return metaInput.ReqResp.ID()
	}
	return metaInput.Input
}

func (metaInput *MetaInput) MarshalString() (string, error) {
	b, err := metaInput.marshalToBuffer()
	return b.String(), err
}

func (metaInput *MetaInput) MustMarshalString() string {
	marshaled, _ := metaInput.MarshalString()
	return marshaled
}

func (metaInput *MetaInput) MarshalBytes() ([]byte, error) {
	b, err := metaInput.marshalToBuffer()
	return b.Bytes(), err
}

func (metaInput *MetaInput) MustMarshalBytes() []byte {
	marshaled, _ := metaInput.MarshalBytes()
	return marshaled
}

func (metaInput *MetaInput) Unmarshal(data string) error {
	return metaInput.UnmarshalBytes(conversion.Bytes(data))
}

// UnmarshalBytes decodes a marshaled input from data. It does not retain data,
// so the caller may reuse the buffer after the call returns.
func (metaInput *MetaInput) UnmarshalBytes(data []byte) error {
	return json.Unmarshal(data, metaInput)
}

func (metaInput *MetaInput) Clone() *MetaInput {
	metaInput.mu.Lock()
	defer metaInput.mu.Unlock()

	input := NewMetaInput()
	input.Input = metaInput.Input
	input.CustomIP = metaInput.CustomIP
	input.hash = metaInput.hash
	if metaInput.ReqResp != nil {
		input.ReqResp = metaInput.ReqResp.Clone()
	}
	return input
}

func (metaInput *MetaInput) PrettyPrint() string {
	if metaInput.CustomIP != "" {
		return fmt.Sprintf("%s [%s]", metaInput.Input, metaInput.CustomIP)
	}
	if metaInput.ReqResp != nil {
		return fmt.Sprintf("%s [%s]", metaInput.ReqResp.URL.String(), metaInput.ReqResp.Request.Method)
	}
	return metaInput.Input
}

// GetScanHash returns a unique hash that represents a scan by hashing (metainput + templateId)
func (metaInput *MetaInput) GetScanHash(templateId string) string {
	// there may be some cases where metainput is changed ex: while executing self-contained template etc
	// but that totally changes the scanID/hash so to avoid that we compute hash only once
	// and reuse it for all subsequent calls
	metaInput.mu.Lock()
	defer metaInput.mu.Unlock()

	if metaInput.hash == "" {
		var rawRequest string
		if metaInput.ReqResp != nil {
			rawRequest = metaInput.ReqResp.ID()
		}
		metaInput.hash = getMd5Hash(templateId + ":" + metaInput.Input + ":" + metaInput.CustomIP + rawRequest)
	}
	return metaInput.hash
}

// SeparateScan gives the input a scan hash of its own, so a template run on it
// keeps its template context apart from other runs of the same template on
// the same target that happen at the same time, such as the subtemplates a
// workflow step starts once per match.
func (metaInput *MetaInput) SeparateScan() {
	metaInput.mu.Lock()
	defer metaInput.mu.Unlock()

	metaInput.hash = getMd5Hash(metaInput.hash + ":" + ksuid.New().String())
}

func getMd5Hash(data string) string {
	bin := md5.Sum([]byte(data))
	return string(bin[:])
}
