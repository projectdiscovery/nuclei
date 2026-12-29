package http_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// executePathRequest compiles a GET request for path and runs it against server,
// reporting whether the server saw a request and what the executor returned.
func executePathRequest(t *testing.T, path string, serverURL string) (int32, error) {
	t.Helper()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "section-marker",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "section-marker"},
	})

	request := &httpprotocol.Request{
		Path:   []string{server.URL + path},
		Method: httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), serverURL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	return hits.Load(), err
}

// TestRequestWithUnresolvedSectionMarkerIsNotSent covers the marker form the
// guard used to miss: a §name§ marker that never resolved must stop the request
// the same way a {{name}} marker does, instead of being sent to the target with
// the marker in the path.
func TestRequestWithUnresolvedSectionMarkerIsNotSent(t *testing.T) {
	hits, _ := executePathRequest(t, "/api/§missing§", "http://127.0.0.1")
	require.Zero(t, hits, "a request carrying an unresolved section marker must not reach the target")
}

// TestRequestWithUnresolvedBraceMarkerIsNotSent is the same case in the brace
// form, which already stopped: it keeps the two forms pinned together.
func TestRequestWithUnresolvedBraceMarkerIsNotSent(t *testing.T) {
	hits, _ := executePathRequest(t, "/api/{{missing}}", "http://127.0.0.1")
	require.Zero(t, hits)
}

// TestRequestWithSectionMarkerInATruncatedBodyIsNotSent covers the part of the
// body a truncated dump leaves out: a section marker there has to stop the
// request like one in the dumped bytes does.
func TestRequestWithSectionMarkerInATruncatedBodyIsNotSent(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.RequestSaveSize = 32
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "section-marker-body",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "section-marker-body"},
	})

	request := &httpprotocol.Request{
		Path:   []string{server.URL + "/api"},
		Method: httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Body:   strings.Repeat("A", 200) + "=§missing§",
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	require.NoError(t, err)
	require.Zero(t, hits.Load(), "a request whose body carries an unresolved section marker must not reach the target")
}

// TestAwsSignedBodyWithAnIgnoredNameBesideAnUnresolvedOneIsNotSent covers the
// ignore list a signature puts on the guard. The signer fills §region§, so the
// renderer has already replaced it by the time the guard reads the request; a
// marker beside it that never resolved is still an unresolved variable, and the
// request must not reach the target with it in the body.
func TestAwsSignedBodyWithAnIgnoredNameBesideAnUnresolvedOneIsNotSent(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "aws-ignored-name",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "aws-ignored-name"},
	})

	request := &httpprotocol.Request{
		Path:      []string{server.URL + "/api"},
		Method:    httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Body:      "§missing§region§",
		Signature: httpprotocol.SignatureTypeHolder{Value: httpprotocol.AWSSignature},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	// A single request reports a guard stop as no error, the same way the other
	// cases in this file do, so the proof is that nothing was sent and the
	// signer never ran: before the fix the guard passed the body, the signer
	// hung on missing credentials and this returned its deadline error.
	require.NoError(t, err, "the guard stops the request before the signer runs")
	require.Zero(t, hits.Load(), "a body carrying an unresolved section marker must not reach the target")
}

// TestAwsSignedBodyWithACLIVarBesideARegionIsSent covers the names the render
// substitutes beside the signature's own: the authored body holds a CLI
// variable and a signer default next to each other, both resolve, and the
// request must reach the target.
func TestAwsSignedBodyWithACLIVarBesideARegionIsSent(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	require.NoError(t, options.Vars.Set("token=VAL"))
	require.NoError(t, options.Vars.Set("aws-id=test"))
	require.NoError(t, options.Vars.Set("aws-secret=test"))

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "aws-cli-var",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "aws-cli-var"},
	})

	request := &httpprotocol.Request{
		Path:      []string{server.URL + "/api"},
		Method:    httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Body:      "§token§region§",
		Signature: httpprotocol.SignatureTypeHolder{Value: httpprotocol.AWSSignature},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	require.NoError(t, err)
	require.EqualValues(t, 1, hits.Load(), "a body whose markers all resolve must reach the target")
}

// TestAwsSignedRawTemplateIsCheckedPerRequest covers a raw template with more
// than one request: the first one carries no marker, so it must not be refused
// for the marker the second one holds.
func TestAwsSignedRawTemplateIsCheckedPerRequest(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "aws-raw-per-request",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "aws-raw-per-request"},
	})

	request := &httpprotocol.Request{
		Raw: []string{
			"GET /first HTTP/1.1\nHost: {{Hostname}}\n\n",
			"POST /second HTTP/1.1\nHost: {{Hostname}}\n\n§token§region§",
		},
		Signature: httpprotocol.SignatureTypeHolder{Value: httpprotocol.AWSSignature},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	// Without credentials the signer cannot finish, so the proof that the first
	// request was not refused is that the run got as far as signing it: a guard
	// stop returns no error at all for a single request.
	require.Error(t, err, "the first raw request must reach the signer, not be refused for the second request's marker")
}

// TestAwsSignedSafeRawTemplateBodyIsChecked covers a self-contained raw AWS
// template: it has no rawRequest, so the authored body has to come from the raw
// text itself. The signer's own defaults are rendered in before the request is
// dumped, and §missing§region§ renders to §missingus-east-2, a section sign with
// no closer, which the dump check cannot see. Without the authored body the
// request reaches the signer: before the change it did, and the run ended on the
// signer's credential deadline instead of stopping here.
func TestAwsSignedSafeRawTemplateBodyIsChecked(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "http://")

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "aws-raw-safe-body",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "aws-raw-safe-body"},
	})

	request := &httpprotocol.Request{
		SelfContained: true,
		Raw:           []string{fmt.Sprintf("POST /safe HTTP/1.1\nHost: %s\n\n§missing§region§", host)},
		Signature:     httpprotocol.SignatureTypeHolder{Value: httpprotocol.AWSSignature},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	require.NoError(t, err, "the guard stops the request before the signer runs")
	require.Zero(t, hits.Load(), "a body carrying an unresolved section marker must not reach the target")
}
