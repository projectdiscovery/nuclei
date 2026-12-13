package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/stretchr/testify/require"
)

func TestTagBasedFilter(t *testing.T) {
	newDummyTemplate := func(id string, tags, authors []string, severityValue severity.Severity, protocolType types.ProtocolType) *Template {
		dummyTemplate := &Template{}
		if id != "" {
			dummyTemplate.ID = id
		}
		if len(tags) > 0 {
			dummyTemplate.Info.Tags = stringslice.StringSlice{Value: tags}
		}
		if len(authors) > 0 {
			dummyTemplate.Info.Authors = stringslice.StringSlice{Value: authors}
		}
		dummyTemplate.Info.SeverityHolder = severity.Holder{Severity: severityValue}
		switch protocolType {
		case types.DNSProtocol:
			dummyTemplate.RequestsDNS = []*dns.Request{{}}
		case types.HTTPProtocol:
			dummyTemplate.RequestsHTTP = []*http.Request{{}}
		}
		return dummyTemplate
	}

	filter, err := NewTagFilter(&TagFilterConfig{
		Tags: []string{"cves", "2021", "jira"},
	})
	require.Nil(t, err)

	t.Run("true", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("", []string{"jira"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
	})
	t.Run("false", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("", []string{"consul"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-extra-tags-positive", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("", []string{"cves", "vuln"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, []string{"vuln"})
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-extra-tags-negative", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("", []string{"cves"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, []string{"vuln"})
		require.False(t, matched, "could not get correct match")
	})

	t.Run("not-match-excludes", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			ExcludeTags: []string{"dos"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"dos"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, err := filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
		require.Equal(t, ErrExcluded, err, "could not get correct error")
	})
	t.Run("match-includes", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Tags:        []string{"cves", "fuzz"},
			ExcludeTags: []string{"dos", "fuzz"},
			IncludeTags: []string{"fuzz"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, err := filter.Match(dummyTemplate, nil)
		require.Nil(t, err, "could not get match")
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-includes", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			IncludeTags: []string{"fuzz"},
			ExcludeTags: []string{"fuzz"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, err := filter.Match(dummyTemplate, nil)
		require.Nil(t, err, "could not get match")
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-author", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Authors: []string{"pdteam"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-severity", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Severities: severity.Severities{severity.High},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.High, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-id", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			IncludeIds: []string{"cve-test"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("cve-test", nil, nil, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-exclude-severity", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			ExcludeSeverities: severity.Severities{severity.Low},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.High, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-exclude-with-tags", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Tags:        []string{"tag"},
			ExcludeTags: []string{"another"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("", []string{"another"}, []string{"pdteam"}, severity.High, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-conditions", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Authors:    []string{"pdteam"},
			Tags:       []string{"jira"},
			Severities: severity.Severities{severity.High},
		})
		require.Nil(t, err)

		dummyTemplate := newDummyTemplate("", []string{"jira", "cve"}, []string{"pdteam", "someOtherUser"}, severity.High, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("", []string{"jira"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("", []string{"jira"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("", []string{"consul"}, []string{"random"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-type", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			Protocols: []types.ProtocolType{types.HTTPProtocol},
		})
		require.Nil(t, err)

		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.High, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
	})
	t.Run("match-exclude-id", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			ExcludeIds: []string{"cve-test"},
		})
		require.Nil(t, err)
		dummyTemplate := newDummyTemplate("cve-test1", nil, nil, severity.High, types.DNSProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("cve-test", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-exclude-id-over-include-id", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			IncludeIds: []string{"cve-test"},
			ExcludeIds: []string{"cve-test"},
		})
		require.NoError(t, err)
		dummyTemplate := newDummyTemplate("cve-test", nil, nil, severity.Low, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.False(t, matched, "an excluded id must not match when it is also included")
	})
	t.Run("match-exclude-id-also-excluded-as-tag", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			ExcludeTags: []string{"dup"},
			ExcludeIds:  []string{"dup"},
		})
		require.NoError(t, err)

		dummyTemplate := newDummyTemplate("dup", nil, []string{"pdteam"}, severity.Info, types.HTTPProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})
	t.Run("match-exclude-type", func(t *testing.T) {
		filter, err := NewTagFilter(&TagFilterConfig{
			ExcludeProtocols: []types.ProtocolType{types.HTTPProtocol},
		})
		require.Nil(t, err)

		dummyTemplate := newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.High, types.DNSProtocol)
		matched, _ := filter.Match(dummyTemplate, nil)
		require.True(t, matched, "could not get correct match")
		dummyTemplate = newDummyTemplate("", []string{"fuzz"}, []string{"pdteam"}, severity.Low, types.HTTPProtocol)
		matched, _ = filter.Match(dummyTemplate, nil)
		require.False(t, matched, "could not get correct match")
	})

	t.Run("advanced-filtering-positive", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("test", []string{"jira", "test"}, []string{"test1", "test2"}, severity.High, types.HTTPProtocol)

		// syntax error
		testAdvancedFiltering(t, []string{"id==test'"}, dummyTemplate, true, false)
		// basic properties
		testAdvancedFiltering(t, []string{"id=='test'"}, dummyTemplate, false, true)
		// simple element in slice with 'in' operator, multiple slice elements will require a custom helper function
		testAdvancedFiltering(t, []string{"contains(tags,'test')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"contains(authors,'test1')"}, dummyTemplate, false, true)
		// helper function
		testAdvancedFiltering(t, []string{"contains(id, 'te')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"md5(id)=='098f6bcd4621d373cade4e832627b4f6'"}, dummyTemplate, false, true)
		// boolean operators
		testAdvancedFiltering(t, []string{"id!='nothing' && (contains(id, 'te') && id=='test')&& !contains(tags,'no_tag')"}, dummyTemplate, false, true)
		// create some metadata
		dummyTemplate.Info.Metadata = make(map[string]interface{})
		dummyTemplate.Info.Metadata["test_value"] = "test"
		dummyTemplate.Info.Metadata["bool_value"] = true
		dummyTemplate.Info.Metadata["number_value"] = 1
		testAdvancedFiltering(t, []string{"test_value == 'test' && bool_value && number_value>=1"}, dummyTemplate, false, true)
		// some templates exist with hyphenated fields in the Metadata section.
		dummyTemplate.Info.Metadata["tool-query"] = "test-toolkit"
		testAdvancedFiltering(t, []string{"tool_query == 'test-toolkit'"}, dummyTemplate, false, true)
	})
	t.Run("advanced-filtering-negative", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("test", []string{"jira"}, []string{"test1", "test2"}, severity.High, types.HTTPProtocol)

		// basic properties
		testAdvancedFiltering(t, []string{"id=='test1'"}, dummyTemplate, false, false)
		testAdvancedFiltering(t, []string{"!(id==test') && !contains(tags,'bla')"}, dummyTemplate, true, false)
		// helper function
		testAdvancedFiltering(t, []string{"!contains(id, 'bah')"}, dummyTemplate, false, true)
		// boolean operators with nested negations
		testAdvancedFiltering(t, []string{"id!='nothing' && !(!contains(id, 'te') && id=='test')&& !contains(tags,'no_tag')"}, dummyTemplate, false, true)
		// create some metadata
		dummyTemplate.Info.Metadata = make(map[string]interface{})
		testAdvancedFiltering(t, []string{"non_existent_value == 'test'"}, dummyTemplate, false, false)
	})
	t.Run("template-condition", func(t *testing.T) {
		dummyTemplate := newDummyTemplate("test", []string{"jira"}, []string{"test1", "test2"}, severity.High, types.HTTPProtocol)

		// create some classification
		dummyTemplate.Info.Classification = &model.Classification{
			CVEID:       stringslice.StringSlice{Value: []string{"test-CVEID"}},
			CWEID:       stringslice.StringSlice{Value: []string{"test-CWEID"}},
			CVSSMetrics: "CVSS:3.1/AB:C/DE:F/GH:I/JK:L/M:N/O:P/Q:R/S:T",
			CVSSScore:   5,
			EPSSScore:   0.012345,
			CPE:         "cpe:2.3:a:test:collaboration:1.0.0:-:*:*:*:*:*:*",
		}
		testAdvancedFiltering(t, []string{"cvss_score==5"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"cvss_score>=4"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"epss_score==0.012345"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"cpe=='cpe:2.3:a:test:collaboration:1.0.0:-:*:*:*:*:*:*'"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"contains(cpe,'cpe:2.3')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"cvss_metrics=='CVSS:3.1/AB:C/DE:F/GH:I/JK:L/M:N/O:P/Q:R/S:T'"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"contains(cvss_metrics,'AB:C')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"contains(cwe_id,'test-CWEID')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"contains(cve_id,'test-CVEID')"}, dummyTemplate, false, true)
		testAdvancedFiltering(t, []string{"cvss_score>=6"}, dummyTemplate, false, false)
		// cve_id and cwe_id are arrays, the `==` operator does not work on arrays.
		testAdvancedFiltering(t, []string{"cve_id=='test-CVEID'"}, dummyTemplate, false, false)
		testAdvancedFiltering(t, []string{"cwe_id=='test-CWEID'"}, dummyTemplate, false, false)
	})
}

func testAdvancedFiltering(t *testing.T, includeConditions []string, template *Template, shouldError, shouldMatch bool) {
	// basic properties
	advancedFilter, err := NewTagFilter(&TagFilterConfig{IncludeConditions: includeConditions})
	if shouldError {
		require.NotNil(t, err)
		return
	} else {
		require.Nil(t, err)
	}
	matched, _ := advancedFilter.Match(template, nil)
	require.Equal(t, shouldMatch, matched, "could not get correct match")
}

// A filter value without a comma must be trimmed like each element of a
// comma-separated one: " tech" from a config file or flag used to stay
// " tech" and silently matched nothing.
func TestSplitCommaTrimTrimsSingleValue(t *testing.T) {
	require.Equal(t, []string{"tech"}, splitCommaTrim(" tech "))
	require.Equal(t, []string{"tech"}, splitCommaTrim("Tech"))
	require.Equal(t, []string{"cve", "2021"}, splitCommaTrim("cve, 2021"))
	require.Equal(t, []string{"cve", "2021"}, splitCommaTrim(" cve , 2021 "))
}

// The same value reaches the filter through splitCommaTrimSet, so a padded
// single tag must still match a template carrying it.
func TestTagFilterMatchesPaddedSingleTag(t *testing.T) {
	filter, err := NewTagFilter(&TagFilterConfig{Tags: []string{" tech "}})
	require.NoError(t, err)

	template := &Template{Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"tech"}}}}
	matched, err := filter.Match(template, nil)
	require.NoError(t, err)
	require.True(t, matched, "tag filter with a padded single value must match")
}

// -eid accepts the same wildcards as -id: the metadata index filter drops every
// template whose id matches a pattern, so the per-template filter has to agree.
func TestTagFilterExcludeIDWildcards(t *testing.T) {
	filter, err := NewTagFilter(&TagFilterConfig{ExcludeIds: []string{"cve-2020-*"}})
	require.NoError(t, err)

	matched, err := filter.Match(&Template{ID: "CVE-2020-1234"}, nil)
	require.NoError(t, err)
	require.False(t, matched, "a wildcard exclusion must drop every id it matches")

	matched, err = filter.Match(&Template{ID: "CVE-2021-1234"}, nil)
	require.NoError(t, err)
	require.True(t, matched, "a wildcard exclusion must keep ids it does not match")
}

// The include side already reads its entries as patterns; this is the control
// that shows the asymmetry.
func TestTagFilterIncludeIDWildcards(t *testing.T) {
	filter, err := NewTagFilter(&TagFilterConfig{IncludeIds: []string{"cve-2020-*"}})
	require.NoError(t, err)

	matched, err := filter.Match(&Template{ID: "CVE-2020-1234"}, nil)
	require.NoError(t, err)
	require.True(t, matched, "a wildcard include must keep every id it matches")

	matched, err = filter.Match(&Template{ID: "CVE-2021-1234"}, nil)
	require.NoError(t, err)
	require.False(t, matched, "a wildcard include must drop ids it does not match")
}
