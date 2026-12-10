package projectfile

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/hmap/store/hybrid"
)

var (
	ErrNotFound    = errors.New("not found")
	regexUserAgent = regexp.MustCompile(`(?mi)\r\nUser-Agent: .+\r\n`)
	// defaultInteractDomains covers the default interactsh servers plus the
	// legacy interact.sh domain.
	defaultInteractDomains = []string{
		"interact.sh",
		"oast.pro",
		"oast.live",
		"oast.site",
		"oast.online",
		"oast.fun",
		"oast.me",
	}
	regexDefaultInteract = buildInteractRegex("")
)

// buildInteractRegex builds a pattern that strips any host under the active
// interactsh server domains (from -iserver when set, plus the default servers).
func buildInteractRegex(serverURLs string) *regexp.Regexp {
	seen := make(map[string]struct{}, len(defaultInteractDomains))
	var quoted []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				raw = u.Hostname()
			}
		} else if host, _, ok := strings.Cut(raw, ":"); ok && host != "" {
			raw = host
		}
		raw = strings.ToLower(strings.TrimSuffix(raw, "."))
		if raw == "" {
			return
		}
		if _, dup := seen[raw]; dup {
			return
		}
		seen[raw] = struct{}{}
		quoted = append(quoted, regexp.QuoteMeta(raw))
	}
	for _, d := range defaultInteractDomains {
		add(d)
	}
	for _, s := range strings.Split(serverURLs, ",") {
		add(s)
	}
	// A host is either one of the server domains or ends in dot plus one of them,
	// so the labels in front are the correlation id and the match covers the whole
	// host. A hostname character on either side means the text is not one of our
	// hosts: "shop.toast.me" contains "oast.me" but is a different name, and it has
	// to keep its own request. The two boundary characters are captured so the
	// replacement can put them back.
	return regexp.MustCompile(`(?i)(^|[^a-z0-9._-])(?:[a-z0-9_-]+\.)*(?:` + strings.Join(quoted, "|") + `)($|[^a-z0-9._-])`)
}

type Options struct {
	Path          string
	Cleanup       bool
	InteractshURL string
}

type ProjectFile struct {
	Path          string
	hm            *hybrid.HybridMap
	regexInteract *regexp.Regexp
}

func New(options *Options) (*ProjectFile, error) {
	var p ProjectFile
	hOptions := hybrid.DefaultDiskOptions
	hOptions.Path = options.Path
	hOptions.Cleanup = options.Cleanup
	var err error
	p.hm, err = hybrid.New(hOptions)
	if err != nil {
		return nil, err
	}
	if options.InteractshURL != "" {
		p.regexInteract = buildInteractRegex(options.InteractshURL)
	} else {
		p.regexInteract = regexDefaultInteract
	}

	return &p, nil
}

func (pf *ProjectFile) cleanupData(data []byte) []byte {
	// ignore all user agents
	data = regexUserAgent.ReplaceAll(data, []byte("\r\n"))
	// ignore interact markers
	re := pf.regexInteract
	if re == nil {
		re = regexDefaultInteract
	}
	// A match takes the character that ends it, so a value holding two hosts one
	// character apart ("a.oast.pro,b.oast.pro") leaves the second one for the next
	// pass. Go's regexp is RE2, which has neither lookahead nor lookbehind to match a
	// boundary without taking it, so the replacement is repeated until the value
	// stops changing. A pass that changes anything removes at least the server
	// domain itself, so the loop ends.
	for {
		next := re.ReplaceAll(data, []byte("${1}${2}"))
		if bytes.Equal(next, data) {
			return data
		}
		data = next
	}
}

func (pf *ProjectFile) Get(req []byte) (*http.Response, error) {
	reqHash, err := hash(pf.cleanupData(req))
	if err != nil {
		return nil, err
	}

	data, ok := pf.hm.Get(reqHash)
	if !ok {
		return nil, ErrNotFound
	}

	var httpRecord HTTPRecord
	httpRecord.Response = newInternalResponse()
	if err := unmarshal(data, &httpRecord); err != nil {
		return nil, err
	}

	return fromInternalResponse(httpRecord.Response), nil
}

func (pf *ProjectFile) Set(req []byte, resp *http.Response, data []byte) error {
	reqHash, err := hash(pf.cleanupData(req))
	if err != nil {
		return err
	}

	var httpRecord HTTPRecord
	httpRecord.Request = req
	httpRecord.Response = toInternalResponse(resp, data)
	data, err = marshal(httpRecord)
	if err != nil {
		return err
	}

	return pf.hm.Set(reqHash, data)
}

func (pf *ProjectFile) Close() {
	_ = pf.hm.Close()
}
