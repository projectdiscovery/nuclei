package http

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
)

// newReplayClient builds the client that re-sends findings through proxy. It
// uses the scan's TLS configuration so a replay reaches the target the same way.
func newReplayClient(options *types.Options) (*http.Client, error) {
	proxyURL, err := url.Parse(options.ReplayProxy)
	if err != nil {
		return nil, errkit.Wrapf(err, "invalid replay proxy %q", options.ReplayProxy)
	}
	tlsConfig, err := httpclientpool.NewTLSConfig(options)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: options.GetTimeouts().HttpTimeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: tlsConfig,
			// keep the request as sent, without an added Accept-Encoding
			DisableCompression: true,
		},
		// the proxy must record the request that matched, not where it redirects
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// replayRequest re-sends a request that produced a finding through the replay
// proxy, so it lands in a tool such as Burp without routing the whole scan
// through it. The response is discarded and failures are only logged: a replay
// must never affect the scan. body replaces the body in the dump when the
// dump holds only part of it.
func (request *Request) replayRequest(dumpedRequest, body []byte, formedURL string) {
	if request.replayClient == nil {
		return
	}
	dump := bufio.NewReader(bytes.NewReader(dumpedRequest))
	replay, err := http.ReadRequest(dump)
	if err != nil {
		gologger.Debug().Msgf("[%s] could not parse request to replay: %s", request.options.TemplateID, err)
		return
	}
	if body != nil {
		replay.Body = io.NopCloser(bytes.NewReader(body))
		if len(replay.TransferEncoding) == 0 {
			replay.ContentLength = int64(len(body))
		}
	} else if replay.ContentLength <= 0 && len(replay.TransferEncoding) == 0 {
		// unsafe raw requests are dumped as written and may carry a body without
		// declaring its length; ReadRequest would then treat them as bodyless
		if rest, _ := io.ReadAll(dump); len(rest) > 0 {
			replay.Body = io.NopCloser(bytes.NewReader(rest))
			replay.ContentLength = int64(len(rest))
		}
	}
	target, err := url.Parse(formedURL)
	if err != nil {
		gologger.Debug().Msgf("[%s] could not parse URL to replay %q: %s", request.options.TemplateID, formedURL, err)
		return
	}
	replay.RequestURI = ""
	replay.URL = target

	resp, err := request.replayClient.Do(replay)
	if err != nil {
		proxy := request.options.Options.ReplayProxy
		if proxyURL, perr := url.Parse(proxy); perr == nil {
			proxy = proxyURL.Redacted()
		}
		gologger.Debug().Msgf("[%s] could not replay %s through %s: %s", request.options.TemplateID, formedURL, proxy, err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}
