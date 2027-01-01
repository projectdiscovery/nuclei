package protocols

import (
	"reflect"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCloneOperatorsCopiesAuthoredFields(t *testing.T) {
	source := operators.Operators{
		MatchersCondition: "and",
		TemplateID:        "cached-template",
		Matchers: []*matchers.Matcher{
			{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"first"},
			},
		},
		Extractors: []*extractors.Extractor{
			{
				Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex: []string{"token=(.+)"},
			},
		},
	}

	cloned := CloneOperators(source)

	require.Equal(t, source.MatchersCondition, cloned.MatchersCondition)
	require.Empty(t, cloned.TemplateID)
	require.Nil(t, cloned.ExcludeMatchers)
	require.Equal(t, source.Matchers[0].Words, cloned.Matchers[0].Words)
	require.Equal(t, source.Extractors[0].Regex, cloned.Extractors[0].Regex)
	require.NotSame(t, source.Matchers[0], cloned.Matchers[0])
	require.NotSame(t, source.Extractors[0], cloned.Extractors[0])

	cloned.Matchers[0].Words[0] = "second"
	cloned.Extractors[0].Regex[0] = "session=(.+)"
	require.Equal(t, "first", source.Matchers[0].Words[0])
	require.Equal(t, "token=(.+)", source.Extractors[0].Regex[0])
}

func TestCloneOperatorsHandlesZeroValue(t *testing.T) {
	cloned := CloneOperators(operators.Operators{})
	require.Empty(t, cloned.Matchers)
	require.Empty(t, cloned.Extractors)
}

func TestCloneMatchersCopiesDefinitions(t *testing.T) {
	source := []*matchers.Matcher{
		{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"first"},
		},
	}

	cloned := CloneMatchers(source)

	require.Equal(t, source[0].Words, cloned[0].Words)
	require.NotSame(t, source[0], cloned[0])

	cloned[0].Words[0] = "second"
	require.Equal(t, "first", source[0].Words[0])
	require.Nil(t, CloneMatchers(nil))
}

func TestCloneExportedValueCopiesCompositeFields(t *testing.T) {
	type cloneFixture struct {
		Any      any
		Ptr      *int
		NilPtr   *int
		Slice    []string
		NilSlice []string
		Map      map[string][]int
		NilMap   map[string]string
		Array    [2]*int
	}

	first := 1
	second := 2
	source := cloneFixture{
		Any:   []string{"value"},
		Ptr:   &first,
		Slice: []string{"a", "b"},
		Map:   map[string][]int{"numbers": {1, 2}},
		Array: [2]*int{&first, &second},
	}

	cloned := cloneExportedValue(reflect.ValueOf(source)).Interface().(cloneFixture)

	require.Equal(t, source.Any, cloned.Any)
	require.Equal(t, source.Slice, cloned.Slice)
	require.Equal(t, source.Map, cloned.Map)
	require.NotSame(t, source.Ptr, cloned.Ptr)
	require.NotSame(t, source.Array[0], cloned.Array[0])
	require.Nil(t, cloned.NilPtr)
	require.Nil(t, cloned.NilSlice)
	require.Nil(t, cloned.NilMap)

	cloned.Any.([]string)[0] = "changed"
	cloned.Slice[0] = "changed"
	cloned.Map["numbers"][0] = 3
	*cloned.Ptr = 4
	*cloned.Array[0] = 5

	require.Equal(t, []string{"value"}, source.Any)
	require.Equal(t, []string{"a", "b"}, source.Slice)
	require.Equal(t, []int{1, 2}, source.Map["numbers"])
	require.Equal(t, 1, *source.Ptr)
	require.Equal(t, 1, *source.Array[0])
}

func TestCloneExportedValueHandlesInvalidValue(t *testing.T) {
	require.False(t, cloneExportedValue(reflect.Value{}).IsValid())
}

func TestExecutorOptionsCopyPreservesInteractshScope(t *testing.T) {
	client, err := interactsh.New(interactsh.DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	scope := client.NewRequestScope()

	copy := (&ExecutorOptions{Interactsh: client, InteractshScope: scope}).Copy()
	require.Same(t, client, copy.Interactsh)
	require.Same(t, scope, copy.InteractshScope)
}

func TestExecutorOptionsEvalContextRebuildsAfterApplyNewEngineOptions(t *testing.T) {
	firstCatalog := disk.NewCatalog("first")
	secondCatalog := disk.NewCatalog("second")
	reused := &ExecutorOptions{
		Options:      &types.Options{ExecutionId: "first"},
		TemplatePath: "templates/example.yaml",
		Catalog:      firstCatalog,
	}

	first := reused.EvalContext()
	require.NotNil(t, first)
	require.Same(t, reused.Options, first.Options)
	require.NotNil(t, first.Files)
	require.Equal(t, "templates/example.yaml", first.Files.TemplatePath)
	require.Same(t, firstCatalog, first.Files.Catalog)
	require.Same(t, first, reused.EvalContext(), "unchanged options must reuse the context")

	reused.ApplyNewEngineOptions(&ExecutorOptions{
		Options: &types.Options{ExecutionId: "second", AllowLocalFileAccess: true},
		Catalog: secondCatalog,
	})

	second := reused.EvalContext()
	require.NotSame(t, first, second)
	require.Same(t, reused.Options, second.Options)
	require.True(t, second.Options.AllowLocalFileAccess)
	require.NotNil(t, second.Files)
	require.Equal(t, "templates/example.yaml", second.Files.TemplatePath)
	require.Same(t, secondCatalog, second.Files.Catalog)
	require.Same(t, second, reused.EvalContext())
}

func TestExecutorOptionsEvalContextNilWithoutOptions(t *testing.T) {
	var nilOptions *ExecutorOptions
	require.Nil(t, nilOptions.EvalContext())
	require.Nil(t, (&ExecutorOptions{}).EvalContext())
}

func TestExecutorOptionsApplyNewEngineOptionsReplacesInteractshScope(t *testing.T) {
	client, err := interactsh.New(interactsh.DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	previous := client.NewRequestScope()
	next := client.NewRequestScope()

	reused := &ExecutorOptions{Interactsh: client, InteractshScope: previous}
	reused.ApplyNewEngineOptions(&ExecutorOptions{
		Options:         &types.Options{},
		Interactsh:      client,
		InteractshScope: next,
	})

	require.Same(t, next, reused.InteractshScope)
}

func TestIsOutOfBandConfirmedNeedsInteractshMatchers(t *testing.T) {
	event := output.InternalEvent{"interactsh_protocol": "dns"}
	bodyOnly := &operators.Operators{Matchers: []*matchers.Matcher{{Part: "body", Words: []string{"hi"}}}}
	oob := &operators.Operators{Matchers: []*matchers.Matcher{{Part: "interactsh_protocol", Words: []string{"dns"}}}}

	// a response header named Interactsh-Protocol sets the same key
	require.False(t, isOutOfBandConfirmed(bodyOnly, event))
	require.True(t, isOutOfBandConfirmed(oob, event))
	require.False(t, isOutOfBandConfirmed(oob, output.InternalEvent{}))
}

// Every protocol copies the executor options once per execution and builds its
// request from the copy, so a field the copy drops is silently lost for every
// request the scan makes. CustomFastdialer is the caller's dialer: without it
// the scan ignores the resolver, proxy and TLS settings it was handed.
func TestCopyKeepsTheCustomFastdialer(t *testing.T) {
	dialer := &fastdialer.Dialer{}
	options := &ExecutorOptions{CustomFastdialer: dialer}

	require.Same(t, dialer, options.Copy().CustomFastdialer,
		"a copied executor options must keep the caller's dialer")
}
