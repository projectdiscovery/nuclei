package multiproto_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// Template with two http request blocks; the first block matches, so with
// stop-at-first-match the second block must never fire.
const safmTemplate = `id: safm-multiproto-repro
info:
  name: safm-multiproto-repro
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/one"
    matchers:
      - type: word
        words:
          - "hello-one"
  - method: GET
    path:
      - "{{BaseURL}}/two"
    matchers:
      - type: word
        words:
          - "hello-two"
`

// TestStopAtFirstMatchMultiproto: a multi-request (multiproto engine) template
// must honor stop-at-first-match per target. On dev the multiproto engine has
// no stop check at all, so /two is still requested after /one matched.
func TestStopAtFirstMatchMultiproto(t *testing.T) {
	var hitsOne, hitsTwo atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			hitsOne.Add(1)
			_, _ = fmt.Fprint(w, "hello-one")
		case "/two":
			hitsTwo.Add(1)
			_, _ = fmt.Fprint(w, "hello-two")
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "safm.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(safmTemplate), 0o644))

	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.Equal(t, 2, len(tmpl.RequestsQueue))
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	gotresults, err := tmpl.Executer.Execute(ctx)
	require.NoError(t, err, "could not execute template")
	require.True(t, gotresults, "expected the first request to match")

	require.Equal(t, int32(1), hitsOne.Load(), "request one should fire exactly once")
	require.Equal(t, int32(0), hitsTwo.Load(), "request two must not fire after the first request matched with -spm")
}

// TestStopAtFirstMatchMultiprotoNoMatch: without a match on request one the
// second request must still fire (stop only on match).
func TestStopAtFirstMatchMultiprotoNoMatch(t *testing.T) {
	var hitsOne, hitsTwo atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			hitsOne.Add(1)
			_, _ = fmt.Fprint(w, "nothing-here")
		case "/two":
			hitsTwo.Add(1)
			_, _ = fmt.Fprint(w, "hello-two")
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "safm.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(safmTemplate), 0o644))

	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	_, err = tmpl.Executer.Execute(ctx)
	require.NoError(t, err, "could not execute template")

	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(1), hitsTwo.Load(), "second request must fire when the first did not match")
}

// extractorTemplate: request one only extracts (no matchers), request two
// matches. The login-flow pattern: extraction must not count as a match.
const extractorTemplate = `id: safm-multiproto-extractor
info:
  name: safm-multiproto-extractor
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/one"
    extractors:
      - type: regex
        name: token
        internal: true
        regex:
          - "token=([a-z]+)"
  - method: GET
    path:
      - "{{BaseURL}}/two"
    matchers:
      - type: word
        words:
          - "hello-two"
`

// TestStopAtFirstMatchMultiprotoExtractorFirst: an extractor-only first
// request is not a match, so request two must still fire with -spm.
func TestStopAtFirstMatchMultiprotoExtractorFirst(t *testing.T) {
	var hitsOne, hitsTwo atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			hitsOne.Add(1)
			_, _ = fmt.Fprint(w, "token=abc")
		case "/two":
			hitsTwo.Add(1)
			_, _ = fmt.Fprint(w, "hello-two")
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "safm-extractor.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(extractorTemplate), 0o644))

	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	_, err = tmpl.Executer.Execute(ctx)
	require.NoError(t, err, "could not execute template")

	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(1), hitsTwo.Load(), "extractor-only first request must not stop the second request")
}

// TestStopAtFirstMatchMultiprotoPerTarget: a match on target one must not
// stop requests of target two on the same compiled executer. The server
// returns matching content for /one only once, so target two's /one does not
// match and its /two must fire.
func TestStopAtFirstMatchMultiprotoPerTarget(t *testing.T) {
	var hitsOne, hitsTwo atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			if hitsOne.Add(1) == 1 {
				_, _ = fmt.Fprint(w, "hello-one") // first target matches
				return
			}
			_, _ = fmt.Fprint(w, "nothing-here") // second target does not
		case "/two":
			hitsTwo.Add(1)
			_, _ = fmt.Fprint(w, "hello-two")
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "safm.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(safmTemplate), 0o644))

	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.NoError(t, tmpl.Executer.Compile())

	// target one: matches on request one, request two is skipped
	ctxOne := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	gotresults, err := tmpl.Executer.Execute(ctxOne)
	require.NoError(t, err)
	require.True(t, gotresults)

	// target two on the same executer: does not match on request one, so its
	// request two must still run
	ctxTwo := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	_, err = tmpl.Executer.Execute(ctxTwo)
	require.NoError(t, err)

	require.Equal(t, int32(2), hitsOne.Load(), "both targets should run request one")
	require.Equal(t, int32(1), hitsTwo.Load(), "target two's request two must run (target one's match must not leak across targets)")
}

const safmInternalTemplate = `id: safm-multiproto-internal
info:
  name: safm-multiproto-internal
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/check"
    matchers:
      - type: word
        internal: true
        words:
          - "check-ok"
  - method: GET
    path:
      - "{{BaseURL}}/exploit"
    matchers:
      - type: word
        words:
          - "exploit-ok"
`

// A match of an internal matcher is not a result, so with -spm it must not
// stop the requests that follow it.
func TestStopAtFirstMatchMultiprotoInternalPrecondition(t *testing.T) {
	var hitsExploit atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/check":
			_, _ = fmt.Fprint(w, "check-ok")
		case "/exploit":
			hitsExploit.Add(1)
			_, _ = fmt.Fprint(w, "exploit-ok")
		}
	}))
	defer server.Close()

	templatePath := filepath.Join(t.TempDir(), "safm-internal.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(safmInternalTemplate), 0o644))
	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	matched, err := tmpl.Executer.Execute(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, hitsExploit.Load(), "the request after the internal precondition must be sent")
	require.True(t, matched)
}
