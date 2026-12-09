package protocolinit

import (
	"runtime"
	"testing"

	"github.com/projectdiscovery/gozero/confine"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/sandbox"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/signerpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network/networkclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/whois/rdapclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	_ "github.com/projectdiscovery/utils/global"
)

// Init initializes the client pools for the protocols
func Init(options *types.Options) error {
	if err := protocolstate.Init(options); err != nil {
		return err
	}
	// Landlock is process-wide and irreversible. Under `go test` package CWDs
	// and fixture trees are not in AllowedFileRoots, so applying it would break
	// unrelated unit tests that open relative paths. Sandbox package tests call
	// Apply directly.
	_ = sandbox.Apply(sandbox.Config{
		AllowedRoots:   protocolstate.SandboxFileRoots(options),
		OwnedRoots:     protocolstate.SandboxOwnedFileRoots(options),
		Disabled:       !ProcessSandboxEnabled(options) || testing.Testing(),
		IncludeRuntime: true,
	})
	if err := dnsclientpool.Init(options); err != nil {
		return err
	}
	if err := signerpool.Init(options); err != nil {
		return err
	}
	if err := networkclientpool.Init(options); err != nil {
		return err
	}
	if err := rdapclientpool.Init(options); err != nil {
		return err
	}
	if err := compiler.Init(options); err != nil {
		return err
	}
	return nil
}

// ProcessSandboxEnabled reports whether Init applies the process-wide OS
// filesystem sandbox. It is opt-in through EnableProcessSandbox, which the
// nuclei CLI sets and SDK callers must request explicitly, because the sandbox
// confines the whole host process and cannot be undone. -no-sandbox
// (DisableSandbox) always turns it off. On Linux, when code templates are
// enabled without a reachable Docker sandbox, Landlock is skipped so bubblewrap
// can still mount and confine code template execution.
func ProcessSandboxEnabled(options *types.Options) bool {
	return processSandboxEnabled(options, runtime.GOOS, dockerSandboxAvailable)
}

func processSandboxEnabled(options *types.Options, goos string, dockerAvailable func() bool) bool {
	if options == nil || !options.EnableProcessSandbox || options.DisableSandbox {
		return false
	}
	if goos == "linux" && options.EnableCodeTemplates && !dockerAvailable() {
		return false
	}
	return true
}

func dockerSandboxAvailable() bool {
	c, err := confine.New(&confine.Policy{Backend: confine.BackendDocker})
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func Close(executionId string) {
	dnsclientpool.Close(executionId)
	rdapclientpool.Close(executionId)
	protocolstate.Close(executionId)
}
