package protocolinit

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestProcessSandboxEnabled(t *testing.T) {
	tests := []struct {
		name    string
		options *types.Options
		want    bool
	}{
		{name: "nil options", options: nil, want: false},
		{name: "sdk default", options: &types.Options{}, want: false},
		{name: "cli default", options: &types.Options{EnableProcessSandbox: true}, want: true},
		{name: "cli no-sandbox", options: &types.Options{EnableProcessSandbox: true, DisableSandbox: true}, want: false},
		{name: "disable without enable", options: &types.Options{DisableSandbox: true}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ProcessSandboxEnabled(test.options); got != test.want {
				t.Fatalf("ProcessSandboxEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestProcessSandboxEnabledSurvivesCopy(t *testing.T) {
	options := &types.Options{EnableProcessSandbox: true}
	if !ProcessSandboxEnabled(options.Copy()) {
		t.Fatal("Options.Copy dropped EnableProcessSandbox")
	}
}

func TestProcessSandboxEnabledCodeTemplatesLinux(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }

	opts := &types.Options{EnableProcessSandbox: true, EnableCodeTemplates: true}
	if processSandboxEnabled(opts, "linux", no) {
		t.Fatal("expected landlock to be skipped on linux when -code runs without Docker")
	}
	if !processSandboxEnabled(opts, "linux", yes) {
		t.Fatal("expected landlock to stay enabled on linux when Docker is available")
	}
	if !processSandboxEnabled(opts, "darwin", no) {
		t.Fatal("expected non-linux platforms to ignore the linux landlock/bwrap exception")
	}
}
