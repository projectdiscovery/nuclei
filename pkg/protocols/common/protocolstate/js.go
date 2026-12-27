package protocolstate

import (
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
// a real error is hidden by the recover.
func RunProgram(vm *goja.Runtime, program *goja.Program) (value goja.Value, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			value, err = nil, errkit.Newf("javascript runtime panic: %v", recovered)
		}
	}()
	return vm.RunProgram(program)
}
