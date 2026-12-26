package sandbox

import (
	"sync"

	"github.com/projectdiscovery/gologger"
)

var (
	applyMu sync.Mutex
	// applied is latched only once the sandbox reaches a terminal state:
	// successfully enforced, or provably unavailable on this platform. Failures
	// (missing roots, transient apply errors) do not latch, so a later call with
	// a valid Config can still succeed.
	applied bool
	// enforced is set only when the OS-level sandbox is actually in force.
	enforced bool
)

// Config configures filesystem sandbox enforcement.
type Config struct {
	// AllowedRoots are granted only when they already exist. They cover paths
	// the user pointed nuclei at (targets, templates, cwd); creating a missing
	// one would fabricate a directory that shadows real template resolution.
	AllowedRoots []string
	// OwnedRoots are directories nuclei manages itself (templates, config,
	// state, cache, requested outputs). A missing one is created, because
	// landlock can only reference existing paths and dropping the root would
	// leave the process unable to create it afterwards.
	OwnedRoots []string
	// ReadOnlyRoots are existing files or directories granted read-only access
	// (CLI target lists, templates, workflows, secrets, certs). Keeping them
	// read-only prevents a flag like -l ~/targets.txt from making $HOME
	// writable.
	ReadOnlyRoots []string
	Disabled      bool
	// IncludeRuntime grants read-only access to host paths the nuclei process
	// itself needs (libc, CA certs, /dev, /proc). It must not be folded into
	// AllowedRoots: those roots also feed the JS/code filesystem allowlist.
	IncludeRuntime bool
}

// ResetForTesting clears the apply-once gate. It must only be used from tests.
func ResetForTesting() {
	applyMu.Lock()
	defer applyMu.Unlock()
	applied = false
	enforced = false
}

// Apply enforces the OS-level filesystem sandbox when supported.
// It is safe to call multiple times; only the first successful apply wins.
// A failed attempt does not latch, so a subsequent call with a valid Config can
// still enforce the sandbox.
func Apply(cfg Config) error {
	if cfg.Disabled {
		return nil
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	if applied {
		return nil
	}
	if len(cfg.AllowedRoots) == 0 && len(cfg.OwnedRoots) == 0 && len(cfg.ReadOnlyRoots) == 0 {
		gologger.Verbose().Msgf("filesystem sandbox skipped: %v", ErrNoAllowedRoots)
		return ErrNoAllowedRoots
	}
	if !Supported() {
		gologger.Verbose().Msg("filesystem sandbox is not supported on this platform; relying on Go-level path broker only")
		applied = true
		return nil
	}
	if err := applyPlatform(cfg.AllowedRoots, cfg.OwnedRoots, cfg.ReadOnlyRoots, cfg.IncludeRuntime); err != nil {
		gologger.Warning().Msgf("filesystem sandbox not applied: %v", err)
		return err
	}
	applied = true
	enforced = true
	return nil
}

// Enforced reports whether the OS-level filesystem sandbox is in force for
// this process. Landlock forbids mount(2) for the rest of the process life, so
// tools that need mounts (such as bubblewrap) cannot run once it is enforced.
func Enforced() bool {
	applyMu.Lock()
	defer applyMu.Unlock()
	return enforced
}

// Supported reports whether an OS-level filesystem sandbox is available.
func Supported() bool {
	return platformSupported()
}
