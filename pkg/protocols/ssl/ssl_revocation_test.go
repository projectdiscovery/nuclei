package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func revocationTestOptions(t *testing.T) *protocols.ExecutorOptions {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	return testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-ssl-revoked",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
}

func dslMatcher(expressions ...string) *matchers.Matcher {
	return &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}, DSL: expressions}
}

func TestReadsRevoked(t *testing.T) {
	tests := []struct {
		name        string
		operators   operators.Operators
		multi       bool
		flow        string
		description string
		wantChecks  bool
	}{
		{name: "no operators"},
		{name: "dsl on other fields", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher(`contains(subject_an, "nginx")`, "expired == true")}}},
		{name: "dsl reads revoked", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher("revoked == true")}}, wantChecks: true},
		{name: "matcher part revoked", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Part: "revoked", Words: []string{"true"}}}}, wantChecks: true},
		{name: "json extractor reads revoked", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{".revoked"}}}}, wantChecks: true},
		{name: "json extractor on other field", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{".issuer_org[0]"}}}}},
		{name: "json extractor of the whole response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{"."}}}}, wantChecks: true},
		{name: "dsl extractor of the response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor}, DSL: []string{"response"}}}}, wantChecks: true},
		{name: "word matcher on the response", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Part: "response", Words: []string{"nginx"}}}}, wantChecks: true},
		{name: "word matcher without a part", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"nginx"}}}}},
		{name: "json field query on part response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, Part: "response", JSON: []string{".issuer_org[0]"}}}}},
		{name: "json nested field query", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{".chain[0].subject_cn", ".subject_an[]"}}}}},
		{name: "json query binding then returning the response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{".issuer_org as $x | ."}}}}, wantChecks: true},
		{name: "json query falling back to the response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, JSON: []string{".issuer_org // ."}}}}, wantChecks: true},
		{name: "json whole query on part response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor}, Part: "response", JSON: []string{"."}}}}, wantChecks: true},
		{name: "regex extractor on the response", operators: operators.Operators{Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor}, Regex: []string{"tls1[0-3]"}}}}, wantChecks: true},
		{name: "hex word matcher on the response", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Part: "response", Encoding: "hex", Words: []string{"227265766f6b6564223a74727565"}}}}, wantChecks: true},
		{name: "word matcher on another field", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Part: "subject_cn", Words: []string{"nginx"}}}}},
		{name: "llm matcher with inputs", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Prompt: "same certificate?", Inputs: []string{"{{subject_cn}}", "{{issuer_cn}}"}}}}, wantChecks: true},
		{name: "llm prompt reads revoked", operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.LLMMatcher}, Part: "subject_cn", Prompt: "is {{revoked}} true?"}}}, wantChecks: true},
		{name: "multi-protocol template", multi: true, wantChecks: true},
		{name: "flow template", flow: "ssl()", wantChecks: true},
		{name: "info placeholder reads revoked", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher("expired == true")}}, description: "revoked: {{revoked}}", wantChecks: true},
		{name: "info placeholder of another field", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher("expired == true")}}, description: "issuer: {{issuer_cn}}"},
		{name: "info text without placeholders", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher("expired == true")}}, description: "Expired certificates should be revoked."},
		{name: "info placeholder of the whole response", operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher("expired == true")}}, description: "details: {{response}}", wantChecks: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executerOpts := revocationTestOptions(t)
			executerOpts.IsMultiProtocol = tt.multi
			executerOpts.Flow = tt.flow
			executerOpts.TemplateInfo.Description = tt.description
			request := &Request{Address: "{{Hostname}}", Operators: tt.operators}
			request.options = executerOpts
			require.Equal(t, tt.wantChecks, request.readsRevoked())
		})
	}
}

func TestClusterKeySeparatesRevocationReaders(t *testing.T) {
	newRequest := func(expression string) *Request {
		return &Request{Address: "{{Hostname}}", Operators: operators.Operators{Matchers: []*matchers.Matcher{dslMatcher(expression)}}}
	}
	require.Equal(t, newRequest("expired == true").TmplClusterKey(), newRequest("self_signed == true").TmplClusterKey())
	require.NotEqual(t, newRequest("expired == true").TmplClusterKey(), newRequest("revoked == true").TmplClusterKey())
}

// TestRevocationCheckOnlyWhenRead serves a certificate whose CRL distribution
// point is a local server and counts the CRL downloads.
func TestRevocationCheckOnlyWhenRead(t *testing.T) {
	var crlFetches atomic.Int32
	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crlFetches.Add(1)
		http.Error(w, "no crl", http.StatusNotFound)
	}))
	defer crlServer.Close()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: []string{crlServer.URL + "/ca.crl"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tlsServer.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	tlsServer.StartTLS()
	defer tlsServer.Close()
	hostPort := strings.TrimPrefix(tlsServer.URL, "https://")

	run := func(matcher *matchers.Matcher) {
		t.Helper()
		request := &Request{
			Address:   "{{Hostname}}",
			ScanMode:  "ctls",
			Operators: operators.Operators{Matchers: []*matchers.Matcher{matcher}},
		}
		require.NoError(t, request.Compile(revocationTestOptions(t)))
		var gotEvent output.InternalEvent
		err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), hostPort), nil, nil, func(event *output.InternalWrappedEvent) {
			gotEvent = event.InternalEvent
		})
		require.NoError(t, err)
		require.NotEmpty(t, gotEvent)
	}

	run(dslMatcher("expired == true"))
	require.Zero(t, crlFetches.Load(), "a template that does not read revoked must not download CRLs")

	run(dslMatcher("revoked == true"))
	require.Equal(t, int32(1), crlFetches.Load(), "a template that reads revoked must still check the CRL")
}
