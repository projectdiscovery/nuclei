package templates

import (
	"context"
	"encoding/base64"
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/stretchr/testify/require"
)

// A cluster shares one request across every member template, but each member
// keeps its own code-signature verifier: a signed template must not lend its
// verifier to an unsigned sibling, and an unsigned leader must not strip a
// signed member's verifier, on matches, failures, or the no-callback fallback.
func TestClusterTemplatesPreserveMemberVerifiers(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.Retries = 0
	options.MatcherStatus = true
	testutils.Init(options)

	ts := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		_, _ = io.WriteString(w, "BODY-OK")
	}))
	t.Cleanup(ts.Close)

	const signedVerifier = "projectdiscovery/nuclei-templates"
	info := model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "cluster-verifier"}

	member := func(id, word, verifier, rawTemplate string) *Template {
		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: id, Info: info})
		execOpts.TemplateVerifier = verifier
		if rawTemplate != "" {
			execOpts.RawTemplate = []byte(rawTemplate)
		}
		req := &httpprotocol.Request{
			Method: httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet},
			Path:   []string{"{{BaseURL}}"},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{word},
			}}},
		}
		require.NoError(t, req.Compile(execOpts))
		return &Template{
			ID:               id,
			Info:             info,
			Path:             id + ".yaml",
			RequestsHTTP:     []*httpprotocol.Request{req},
			Options:          execOpts,
			TemplateVerifier: verifier,
		}
	}

	cluster := func(t *testing.T, first, second *Template) (*ClusterExecuter, *[]*output.ResultEvent) {
		t.Helper()
		writer := testutils.NewMockOutputWriter(options.OmitTemplate)
		written := &[]*output.ResultEvent{}
		writer.WriteCallback = func(event *output.ResultEvent) { *written = append(*written, event) }
		callerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "caller", Info: info})
		callerOpts.Output = writer
		final, count, _ := ClusterTemplates([]*Template{first, second}, callerOpts)
		require.Equal(t, 2, count)
		require.Len(t, final, 1)
		executer, ok := final[0].Executer.(*ClusterExecuter)
		require.True(t, ok)
		return executer, written
	}

	byTemplate := func(events []*output.ResultEvent) map[string]*output.ResultEvent {
		out := make(map[string]*output.ResultEvent, len(events))
		for _, event := range events {
			out[event.TemplateID] = event
		}
		return out
	}

	t.Run("matches keep each member verifier", func(t *testing.T) {
		for _, order := range [][2]string{{"signed", "unsigned"}, {"unsigned", "signed"}} {
			t.Run(order[0]+"-first", func(t *testing.T) {
				signed := member("signed-a", "BODY-OK", signedVerifier, "")
				unsigned := member("unsigned-b", "BODY-OK", "", "unsigned-b-yaml")
				first, second := signed, unsigned
				if order[0] == "unsigned" {
					first, second = unsigned, signed
				}
				executer, written := cluster(t, first, second)
				input := contextargs.NewWithInput(t.Context(), ts.URL)
				_, err := executer.Execute(scan.NewScanContext(t.Context(), input))
				require.NoError(t, err)

				events := byTemplate(*written)
				require.Len(t, events, 2)
				require.Equal(t, signedVerifier, events["signed-a"].TemplateVerifier)
				require.Empty(t, events["unsigned-b"].TemplateVerifier)
				require.Empty(t, events["signed-a"].TemplateEncoded)
				require.Equal(t, base64.StdEncoding.EncodeToString([]byte("unsigned-b-yaml")), events["unsigned-b"].TemplateEncoded)
			})
		}
	})

	t.Run("failures keep each member verifier", func(t *testing.T) {
		for _, order := range [][2]string{{"signed", "unsigned"}, {"unsigned", "signed"}} {
			t.Run(order[0]+"-first", func(t *testing.T) {
				signed := member("signed-fail", "NO-MATCH", signedVerifier, "")
				unsigned := member("unsigned-fail", "NO-MATCH", "", "unsigned-fail-yaml")
				first, second := signed, unsigned
				if order[0] == "unsigned" {
					first, second = unsigned, signed
				}
				executer, written := cluster(t, first, second)
				input := contextargs.NewWithInput(t.Context(), ts.URL)
				_, err := executer.Execute(scan.NewScanContext(t.Context(), input))
				require.NoError(t, err)

				events := byTemplate(*written)
				require.Len(t, events, 2)
				require.Equal(t, "https://cloud.projectdiscovery.io/public/signed-fail", events["signed-fail"].TemplateURL)
				require.Empty(t, events["unsigned-fail"].TemplateURL)
			})
		}
	})

	t.Run("fallback failures keep each member verifier", func(t *testing.T) {
		for _, order := range [][2]string{{"signed", "unsigned"}, {"unsigned", "signed"}} {
			t.Run(order[0]+"-first", func(t *testing.T) {
				signed := member("signed-down", "BODY-OK", signedVerifier, "")
				unsigned := member("unsigned-down", "BODY-OK", "", "unsigned-down-yaml")
				first, second := signed, unsigned
				if order[0] == "unsigned" {
					first, second = unsigned, signed
				}
				executer, written := cluster(t, first, second)
				input := contextargs.NewWithInput(t.Context(), "http://127.0.0.1:1")
				// The unreachable target makes the request return a connection error
				// before any callback fires, which is exactly the fallback path.
				_, _ = executer.Execute(scan.NewScanContext(t.Context(), input))

				events := byTemplate(*written)
				require.Len(t, events, 2)
				require.Equal(t, signedVerifier, events["signed-down"].TemplateVerifier)
				require.Empty(t, events["unsigned-down"].TemplateVerifier)
				require.Empty(t, events["signed-down"].TemplateEncoded)
				require.Equal(t, base64.StdEncoding.EncodeToString([]byte("unsigned-down-yaml")), events["unsigned-down"].TemplateEncoded)
			})
		}
	})

	t.Run("execute with results keeps each member verifier", func(t *testing.T) {
		for _, order := range [][2]string{{"signed", "unsigned"}, {"unsigned", "signed"}} {
			t.Run(order[0]+"-first", func(t *testing.T) {
				signed := member("signed-r", "BODY-OK", signedVerifier, "")
				unsigned := member("unsigned-r", "BODY-OK", "", "unsigned-r-yaml")
				first, second := signed, unsigned
				if order[0] == "unsigned" {
					first, second = unsigned, signed
				}
				executer, _ := cluster(t, first, second)
				input := contextargs.NewWithInput(context.Background(), ts.URL)
				ctx := scan.NewScanContext(context.Background(), input)
				eventVerifiers := map[string]string{}
				ctx.OnResult = func(event *output.InternalWrappedEvent) {
					if event.InternalEvent["template-id"] == nil {
						return
					}
					eventVerifiers[event.InternalEvent["template-id"].(string)] = event.InternalEvent["template-verifier"].(string)
				}
				results, err := executer.ExecuteWithResults(ctx)
				require.NoError(t, err)

				events := byTemplate(results)
				require.Len(t, events, 2)
				require.Equal(t, signedVerifier, events["signed-r"].TemplateVerifier)
				require.Empty(t, events["unsigned-r"].TemplateVerifier)
				require.Empty(t, events["signed-r"].TemplateEncoded)
				require.Equal(t, base64.StdEncoding.EncodeToString([]byte("unsigned-r-yaml")), events["unsigned-r"].TemplateEncoded)
				require.Equal(t, signedVerifier, eventVerifiers["signed-r"])
				require.Empty(t, eventVerifiers["unsigned-r"])
			})
		}
	})
}
