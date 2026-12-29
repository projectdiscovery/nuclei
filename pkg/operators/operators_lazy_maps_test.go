package operators

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
)

// Execute builds its result maps on first write. A miss under an AND condition
// still returns a Result, which is where the lazy allocation is observable: the
// result has to carry no maps at all, not empty ones. A default-OR miss returns
// no Result, so it cannot tell the two apart.

func TestExecuteLeavesUnusedMapsNil(t *testing.T) {
	operators := &Operators{
		MatchersCondition: "and",
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"admin"},
			Part:  "body",
		}},
	}
	require.NoError(t, operators.Compile())

	data := map[string]interface{}{"body": "nothing of interest"}
	result, matched := operators.Execute(data, wordMatch, noExtract, false)
	require.NotNil(t, result)
	require.False(t, matched)
	require.False(t, result.Matched)
	require.Nil(t, result.Matches)
	require.Nil(t, result.Extracts)
	require.Nil(t, result.DynamicValues)
	require.Empty(t, result.OutputExtracts)
}

func TestExecuteNamedMatcherRecordsMatch(t *testing.T) {
	operators := &Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"admin"},
			Part:  "body",
			Name:  "admin-panel",
		}},
	}
	require.NoError(t, operators.Compile())

	data := map[string]interface{}{"body": "welcome to the admin panel"}
	result, matched := operators.Execute(data, wordMatch, noExtract, false)
	require.True(t, matched)
	require.NotNil(t, result)
	require.True(t, result.Matched)
	require.True(t, result.HasMatch("admin-panel"))
	require.Equal(t, []string{"admin"}, result.Matches["admin-panel"])
	require.Nil(t, result.Extracts)
	require.Nil(t, result.DynamicValues)
}

func TestExecuteExtractorsRecordValues(t *testing.T) {
	operators := &Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"admin"},
			Part:  "body",
		}},
		Extractors: []*extractors.Extractor{
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"token=([a-z]+)"},
				RegexGroup: 1,
				Name:       "token",
			},
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"session=([a-z0-9]+)"},
				RegexGroup: 1,
				Name:       "session",
				Internal:   true,
			},
		},
	}
	require.NoError(t, operators.Compile())

	data := map[string]interface{}{"body": "admin token=abc session=9f2"}
	result, ok := operators.Execute(data, wordMatch, regexExtract, false)
	require.True(t, ok)
	require.NotNil(t, result)
	require.True(t, result.HasExtract("token"))
	require.Equal(t, []string{"abc"}, result.Extracts["token"])
	require.Equal(t, []string{"9f2"}, result.DynamicValues["session"])
	require.Equal(t, []string{"abc"}, result.OutputExtracts)
}

// TestExecuteDeduplicatesOutputExtractsAcrossExtractors covers the set that
// keeps OutputExtracts free of duplicates: two extractors that yield the same
// value list it once. Without a persisted set the second extractor appends the
// value again, so this is the case that tells the two apart.
func TestExecuteDeduplicatesOutputExtractsAcrossExtractors(t *testing.T) {
	operators := &Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"admin"},
			Part:  "body",
		}},
		Extractors: []*extractors.Extractor{
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"token=([a-z]+)"},
				RegexGroup: 1,
				Name:       "token",
			},
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"value=([a-z]+)"},
				RegexGroup: 1,
				Name:       "value",
			},
		},
	}
	require.NoError(t, operators.Compile())

	data := map[string]interface{}{"body": "admin token=abc value=abc"}
	result, ok := operators.Execute(data, wordMatch, regexExtract, false)
	require.True(t, ok)
	require.Equal(t, []string{"abc"}, result.Extracts["token"])
	require.Equal(t, []string{"abc"}, result.Extracts["value"])
	require.Equal(t, []string{"abc"}, result.OutputExtracts,
		"two extractors yielding the same value have to list it once")
}

// A Result merged into a zero Result must not panic on the nil maps, and the
// merge must carry every value over.
func TestMergeIntoZeroResult(t *testing.T) {
	var target Result
	source := &Result{
		Matched:        true,
		Matches:        map[string][]string{"named": {"a"}},
		Extracts:       map[string][]string{"token": {"abc"}},
		DynamicValues:  map[string][]string{"session": {"9f2"}},
		OutputExtracts: []string{"abc"},
		PayloadValues:  map[string]interface{}{"payload": "value"},
	}

	require.NotPanics(t, func() { target.Merge(source) })
	require.True(t, target.Matched)
	require.True(t, target.HasMatch("named"))
	require.True(t, target.HasExtract("token"))
	require.Equal(t, []string{"9f2"}, target.DynamicValues["session"])
	require.Equal(t, []string{"abc"}, target.OutputExtracts)
	require.Equal(t, map[string]interface{}{"payload": "value"}, target.PayloadValues)
}

// Merging a Result that carries nothing into one that already has values keeps
// the existing values and adds no empty maps.
func TestMergeEmptyResultKeepsExisting(t *testing.T) {
	target := Result{Matches: map[string][]string{"named": {"a"}}}
	target.Merge(&Result{})

	require.Equal(t, map[string][]string{"named": {"a"}}, target.Matches)
	require.Nil(t, target.Extracts)
	require.Nil(t, target.DynamicValues)
}

// The query helpers answer false on a Result that never recorded anything.
func TestHasItemOnEmptyResult(t *testing.T) {
	var result Result
	require.False(t, result.HasMatch("anything"))
	require.False(t, result.HasExtract("anything"))
}

func regexExtract(data map[string]interface{}, extractor *extractors.Extractor) map[string]struct{} {
	return extractor.ExtractRegex(data["body"].(string))
}
