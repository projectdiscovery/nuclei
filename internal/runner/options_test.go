package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/nuclei/v3/pkg/installer"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestParseHeadlessOptionalArguments(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "single value",
			input: "a=b",
			want:  map[string]string{"a": "b"},
		},
		{
			name:  "empty string",
			input: "",
			want:  map[string]string{},
		},
		{
			name:  "empty key",
			input: "=b",
			want:  map[string]string{},
		},
		{
			name:  "empty value",
			input: "a=",
			want:  map[string]string{},
		},
		{
			name:  "double input",
			input: "a=b,c=d",
			want:  map[string]string{"a": "b", "c": "d"},
		},
		{
			name:  "duplicated input",
			input: "a=b,a=b",
			want:  map[string]string{"a": "b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for v := range strings.SplitSeq(tt.input, ",") {
				//nolint
				strsl.Set(v)
			}
			opt := types.Options{HeadlessOptionalArguments: strsl}
			got := opt.ParseHeadlessOptionalArguments()
			require.Equal(t, tt.want, got)
		})
	}
}

// TestValidateOptionsUpdateTemplatesChannel checks that only known templates
// update channels are accepted.
func TestValidateOptionsUpdateTemplatesChannel(t *testing.T) {
	for _, channel := range []string{"", installer.TemplatesChannelStable, installer.TemplatesChannelLatest} {
		require.NoError(t, ValidateOptions(&types.Options{UpdateTemplatesChannel: channel}), "channel %q", channel)
	}
	require.ErrorContains(t, ValidateOptions(&types.Options{UpdateTemplatesChannel: "nightly"}), `invalid templates update channel "nightly"`)
}

func TestReadsTargetsFromStdin(t *testing.T) {
	for _, tc := range []struct {
		name        string
		options     *types.Options
		stdinIsPipe bool
		want        bool
	}{
		{"piped stdin alone", &types.Options{}, true, true},
		{"no pipe", &types.Options{}, false, false},
		{"disabled", &types.Options{DisableStdin: true}, true, false},
		{"targets given with -u", &types.Options{Targets: goflags.StringSlice{"example.com"}}, true, false},
		{"targets given with -l", &types.Options{TargetsFilePath: "targets.txt"}, true, false},
		{"uncover query", &types.Options{UncoverQuery: goflags.StringSlice{"example"}}, true, false},
		{"uncover enabled", &types.Options{Uncover: true}, true, false},
		{"replay", &types.Options{ReplayFile: "events.jsonl"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, readsTargetsFromStdin(tc.options, tc.stdinIsPipe))
		})
	}
}

// The default must remain empty so the provider can distinguish automatic
// IPv6 preference from explicit user-supplied -iv selections.
func TestValidateOptionsIPVersionPreference(t *testing.T) {
	automatic := &types.Options{}
	require.NoError(t, ValidateOptions(automatic))
	require.Empty(t, automatic.IPVersion)
	for _, versions := range []goflags.StringSlice{{"4"}, {"6"}, {"4", "6"}} {
		require.NoError(t, ValidateOptions(&types.Options{IPVersion: versions}))
	}
	require.ErrorContains(t, ValidateOptions(&types.Options{IPVersion: goflags.StringSlice{"7"}}), "unsupported ip version")
}

func TestValidateOptionsAutoTech(t *testing.T) {
	require.NoError(t, ValidateOptions(&types.Options{AutoTech: true}))
	require.ErrorContains(t, ValidateOptions(&types.Options{AutoTech: true, AutomaticScan: true}), "-automatic-scan")
	require.ErrorContains(t, ValidateOptions(&types.Options{AutoTech: true, Resume: "resume.cfg"}), "-resume")
}

// TestValidateOptionsInteractshFeed checks that feed mode needs all three of
// its flags and rejects the flags that pick or disable an interactsh server.
func TestValidateOptionsInteractshFeed(t *testing.T) {
	feedPath := filepath.Join(t.TempDir(), "feed.jsonl")
	require.NoError(t, os.WriteFile(feedPath, nil, 0o600))
	feed := func() *types.Options {
		return &types.Options{
			InteractshCorrelationID: "c0ffee00c0ffee00c0ff",
			InteractshDomain:        "oob.example",
			InteractshFeed:          feedPath,
		}
	}
	require.NoError(t, ValidateOptions(feed()))

	for name, clear := range map[string]func(*types.Options){
		"correlation id": func(o *types.Options) { o.InteractshCorrelationID = "" },
		"domain":         func(o *types.Options) { o.InteractshDomain = "" },
		"feed":           func(o *types.Options) { o.InteractshFeed = "" },
	} {
		options := feed()
		clear(options)
		require.ErrorContains(t, ValidateOptions(options), "must be set together", "without the %s", name)
	}

	options := feed()
	options.NoInteractsh = true
	require.ErrorContains(t, ValidateOptions(options), "-no-interactsh")

	options = feed()
	options.InteractshURL = "https://oast.example"
	require.ErrorContains(t, ValidateOptions(options), "-interactsh-server")

	options = feed()
	options.InteractshToken = "token"
	require.ErrorContains(t, ValidateOptions(options), "-interactsh-token")

	options = feed()
	options.InteractshCorrelationID = "not-an-id"
	require.ErrorContains(t, ValidateOptions(options), "-interactsh-correlation-id must be")

	options = feed()
	options.InteractshDomain = "https://oob.example"
	require.ErrorContains(t, ValidateOptions(options), "-interactsh-domain must be")

	options = feed()
	options.InteractshFeed = filepath.Join(t.TempDir(), "missing.jsonl")
	require.ErrorContains(t, ValidateOptions(options), "could not open interactsh feed", "a mistyped path stops the run at startup")

	options = feed()
	options.InteractshFeed = t.TempDir()
	require.ErrorContains(t, ValidateOptions(options), "is not a regular file", "a directory is rejected")

	// Server flags alone are untouched by feed validation.
	require.NoError(t, ValidateOptions(&types.Options{InteractshURL: "https://oast.example", InteractshToken: "token"}))
	require.NoError(t, ValidateOptions(&types.Options{NoInteractsh: true}))
}

// TestLoadReportingOptionsRejectsAnUnknownKey guards a misspelled key in a
// reporting config: it used to be dropped, so the exporter the user meant to
// configure was never set up and nothing said so.
func TestLoadReportingOptionsRejectsAnUnknownKey(t *testing.T) {
	_, err := LoadReportingOptionsFromBytes([]byte("markdow:\n  directory: out\n"))
	require.ErrorContains(t, err, "markdow")

	options, err := LoadReportingOptionsFromBytes([]byte("markdown:\n  directory: out\n"))
	require.NoError(t, err)
	require.NotNil(t, options.MarkdownExporter)
	require.Equal(t, "out", options.MarkdownExporter.Directory)
}

// TestCreateReportingOptionsRejectsAnUnknownKey guards the CLI path, which decodes
// the file in createReportingOptions rather than through
// LoadReportingOptionsFromBytes: a regression there would bring back #9233 with
// every other test green.
func TestCreateReportingOptionsRejectsAnUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.yaml")
	require.NoError(t, os.WriteFile(path, []byte("markdow:\n  directory: out\n"), 0o600))

	_, err := createReportingOptions(&types.Options{ReportingConfig: path})
	require.ErrorContains(t, err, "markdow")

	// a known key still loads through the same call
	require.NoError(t, os.WriteFile(path, []byte("markdown:\n  directory: out\n"), 0o600))
	options, err := createReportingOptions(&types.Options{ReportingConfig: path})
	require.NoError(t, err)
	require.NotNil(t, options.MarkdownExporter)
	require.Equal(t, "out", options.MarkdownExporter.Directory)
}

// TestValidateInteractshCacheOptionsRefusesNegatives guards the command-line
// path: interactsh.New refuses a negative cache value, but the runner only stops
// on that error in feed mode, so without this check the run continued with no
// interactsh client and skipped every out-of-band template, exit code 0.
func TestValidateInteractshCacheOptionsRefusesNegatives(t *testing.T) {
	require.NoError(t, ValidateOptions(&types.Options{}))

	err := ValidateOptions(&types.Options{InteractionsCacheSize: -1})
	require.ErrorContains(t, err, "-interactions-cache-size cannot be negative")

	err = ValidateOptions(&types.Options{InteractionsEviction: -1})
	require.ErrorContains(t, err, "-interactions-eviction cannot be negative")

	err = ValidateOptions(&types.Options{InteractionsPollDuration: -1})
	require.ErrorContains(t, err, "-interactions-poll-duration cannot be negative")
}
