//go:build linux || darwin

package code

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// TestCodeProtocolExposesDocumentedParts pins the request parts the generated
// template docs promise for a code request (type, host, matched).
//
// The docs are built from RequestPartDefinitions, which lists host and matched,
// but the event only ever carried "input", so a matcher or extractor on either
// documented part found nothing and silently never matched.
func TestCodeProtocolExposesDocumentedParts(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.DisableSandbox = true
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	request, info := newTestRequest(t, []string{"sh"}, "echo hi")
	request.Matchers = []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "host",
		Words: []string{"127.0.0.1"},
	}}

	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	require.NoError(t, request.Compile(executerOpts))

	var got *output.InternalWrappedEvent
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), "127.0.0.1"), nil, nil,
		func(event *output.InternalWrappedEvent) {
			got = event
		})
	require.NoError(t, err)
	require.NotNil(t, got)

	require.Equal(t, "127.0.0.1", got.InternalEvent["host"])
	require.Equal(t, "127.0.0.1", got.InternalEvent["matched"])
	require.NotNil(t, got.OperatorsResult)
	require.True(t, got.OperatorsResult.Matched, "a word matcher on the documented host part should match")
}

// TestCodeProtocolPreservesVariableParts keeps host and matched values that a
// template variable already put in the event, instead of replacing them with
// the target.
func TestCodeProtocolPreservesVariableParts(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.DisableSandbox = true
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	request, info := newTestRequest(t, []string{"sh"}, "echo hi")
	request.Matchers = []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "host",
		Words: []string{"marker"},
	}}

	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.Variables = variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(2),
	}
	executerOpts.Variables.Set("host", "marker")
	executerOpts.Variables.Set("matched", "matched-marker")
	require.NoError(t, request.Compile(executerOpts))

	var got *output.InternalWrappedEvent
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), "127.0.0.1"), nil, nil,
		func(event *output.InternalWrappedEvent) {
			got = event
		})
	require.NoError(t, err)
	require.NotNil(t, got)

	require.Equal(t, "marker", got.InternalEvent["host"])
	require.Equal(t, "matched-marker", got.InternalEvent["matched"])
	require.NotNil(t, got.OperatorsResult)
	require.True(t, got.OperatorsResult.Matched, "a word matcher on the template's host variable should still match")
}
