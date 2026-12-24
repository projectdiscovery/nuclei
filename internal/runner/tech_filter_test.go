package runner

import (
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/core/techfilter"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

func TestFingerprintURLForInput(t *testing.T) {
	require.Equal(t, "http://a/", fingerprintURLForInput("http://a/", "", nil))
	require.Equal(t, "", fingerprintURLForInput("example.com", "", nil))

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hm.Close() })
	require.NoError(t, hm.Set("example.com", []byte("https://example.com")))
	helper := &input.Helper{InputsHTTP: hm, InputsHTTPProbed: true}
	require.Equal(t, "https://example.com", fingerprintURLForInput("example.com", "", helper))
}

func TestFingerprintURLForInputUsesPinnedProbe(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hm.Close() })
	require.NoError(t, hm.Set(input.ProbeKey("app.test", "127.0.0.2"), []byte("https://app.test")))
	helper := &input.Helper{InputsHTTP: hm, InputsHTTPProbed: true}
	require.Equal(t, "https://app.test", fingerprintURLForInput("app.test", "127.0.0.2", helper))
	require.Equal(t, "", fingerprintURLForInput("app.test", "", helper), "an unpinned input never takes a pinned probe")
	require.Equal(t, "", fingerprintURLForInput("app.test", "127.0.0.3", helper), "another pinned ip has its own probe")
}

func TestTechReachabilityIndexKeysPinnedTargets(t *testing.T) {
	wp := &templates.Template{ID: "wp", Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"apache-http-server"}}}}
	nginx := techfilter.ProfileFromFingerprint(map[string][]string{"Nginx": {"Web servers"}})
	idx := &techReachabilityIndex{
		byInput:   map[string]techfilter.HostProfile{input.ProbeKey("app.test", "127.0.0.2"): nginx},
		boundTags: map[string][]string{},
	}
	pinned := &contextargs.MetaInput{Input: "app.test", CustomIP: "127.0.0.2"}
	other := &contextargs.MetaInput{Input: "app.test", CustomIP: "127.0.0.3"}
	unpinned := &contextargs.MetaInput{Input: "app.test"}

	require.False(t, idx.Allow(wp, pinned), "the fingerprint of the pinned ip applies to that ip")
	require.True(t, idx.Allow(wp, other), "another pinned ip has no profile and stays fail-open")
	require.True(t, idx.Allow(wp, unpinned), "an unpinned target never takes a pinned profile")
}
