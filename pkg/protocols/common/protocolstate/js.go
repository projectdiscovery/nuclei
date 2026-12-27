package protocolstate

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja/parser"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/errkit"
)

// maxJSCallDepth bounds how deep a template's script may recurse. goja's own
// default is math.MaxInt32, so a script that calls itself until the process
// runs out of memory takes nuclei down with it.
const maxJSCallDepth = 4096

// NewJSRuntime returns a new javascript runtime
// with defaults set
// i.e sourcemap parsing is disabled by default
func NewJSRuntime() *goja.Runtime {
	vm := goja.New()
	vm.SetParserOptions(parser.WithDisableSourceMaps)
	// a script that recurses without end is stopped with a stack overflow error
	// instead of growing the process until it is killed
	vm.SetMaxCallStackSize(maxJSCallDepth)
	// disable eval by default
	if err := vm.Set("eval", "undefined"); err != nil {
		gologger.Error().Msgf("could not set eval to undefined: %s", err)
	}
	return vm
}

// RunProgram runs a compiled program in the runtime and returns the error the
// runtime reports. A panic raised inside the runtime is turned into an error as
// well: a template's script must not be able to take the process down. An error
// the runtime already returned is passed through unchanged, so nothing that was
// a real error is hidden by the recover. A Go runtime failure is the one panic
// that is not the script's: it keeps its stack and its way out, so a CI run
// still crashes on it with the trace it always had.
func RunProgram(vm *goja.Runtime, program *goja.Program) (value goja.Value, err error) {
	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}
		if _, isRuntimeFailure := recovered.(runtime.Error); isRuntimeFailure {
			panic(recovered)
		}
		if !isScriptError(recovered) {
			// nothing names the place a panic that is neither the script's own
			// error nor a Go runtime failure came from, so keep its stack
			gologger.Debug().Msgf("javascript runtime panic: %v\n%s", recovered, debug.Stack())
		}
		value, err = nil, ScriptError(recovered)
	}()
	value, err = vm.RunProgram(program)
	// a script that recursed past the call stack bound is named for it: the
	// position alone does not tell a template author what stopped them
	var overflow *goja.StackOverflowError
	if errors.As(err, &overflow) {
		err = fmt.Errorf("javascript call depth exceeded %d frames: %w", maxJSCallDepth, overflow)
	}
	return value, err
}

// ScriptError turns a panic raised while running a script, or while reading the
// value it returned, into the error it stands for. The runtime's own errors
// keep their type, so a caller can still match them with errors.Is or errors.As,
// and a call stack that ran out is named as such.
func ScriptError(recovered any) error {
	switch r := recovered.(type) {
	case *goja.InterruptedError:
		// the caller interrupted the run, and matches its own context error
		return r
	case *goja.StackOverflowError:
		return fmt.Errorf("javascript call depth exceeded %d frames: %w", maxJSCallDepth, r)
	case *goja.Exception:
		// thrown by the script itself, and it carries its own position
		return fmt.Errorf("javascript runtime panic: %w", r)
	}
	return errkit.Newf("javascript runtime panic: %v", recovered)
}

// isScriptError reports whether a panic is one the runtime raises for the
// script rather than a failure of the Go code it called.
func isScriptError(recovered any) bool {
	switch recovered.(type) {
	case *goja.Exception, *goja.InterruptedError, *goja.StackOverflowError:
		return true
	}
	return false
}
