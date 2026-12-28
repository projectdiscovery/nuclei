package protocolstate

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja/parser"
	"github.com/projectdiscovery/gologger"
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
	if err != nil {
		// The runtime reports a script's exception as an error, and reading that
		// error's text runs the script: it is turned into the text it stands for
		// here, where the recover above still covers it. A call stack that ran
		// out is named as such, because the position alone does not tell a
		// template author what stopped them.
		err = ScriptError(err)
	}
	return value, err
}

// ScriptError turns a panic raised while running a script, or while reading the
// value it returned, into the error it stands for. The runtime's own errors
// keep their type, so a caller can still match them with errors.Is or errors.As,
// and a call stack that ran out is named as such.
//
// The text of a script's own exception is taken here, once, under a recover:
// rendering it runs the script's toString, which can throw again, and the error
// handed on carries the text it rendered instead of the exception.
func ScriptError(recovered any) error {
	switch r := recovered.(type) {
	case *goja.InterruptedError:
		// the caller interrupted the run, and matches its own context error
		return r
	case *goja.StackOverflowError:
		return &scriptError{text: callDepthExceeded(), overflow: r}
	case *goja.Exception:
		raised, unwrapped := unwrapException(r)
		if interrupted, ok := raised.(*goja.InterruptedError); ok {
			return interrupted
		}
		if unwrapped != nil {
			text, raised := renderText(unwrapped.Error, unreadableErrorText)
			if interrupted, ok := raised.(*goja.InterruptedError); ok {
				return interrupted
			}
			return &scriptError{text: text, exception: r, cause: unwrapped}
		}
		if val := r.Value(); val != nil {
			text, raised := renderText(val.String, unreadableErrorText)
			if interrupted, ok := raised.(*goja.InterruptedError); ok {
				return interrupted
			}
			return &scriptError{text: text, exception: r}
		}
		text, raised := renderText(r.Error, unreadableErrorText)
		if interrupted, ok := raised.(*goja.InterruptedError); ok {
			return interrupted
		}
		return &scriptError{text: text, exception: r}
	case error:
		// an error the runtime already returned: its text is the runtime's own,
		// and no script code runs to read it
		return r
	}
	text, _ := renderText(func() string { return fmt.Sprintf("javascript runtime panic: %v", recovered) }, "javascript runtime panic")
	return &scriptError{text: text}
}

// callDepthExceeded is the message a script that recursed past the bound gets.
func callDepthExceeded() string {
	return fmt.Sprintf("javascript call depth exceeded %d frames", maxJSCallDepth)
}

// unreadableErrorText stands in for an exception whose own text throws.
const unreadableErrorText = "javascript error whose text cannot be read"

// scriptError carries text that was rendered where a script could not run
// again: formatting it a second time would run the script's own code.
//
// It wraps nothing on purpose. errkit renders the innermost error it can reach,
// and the exception is a script value whose rendering runs the script: exposing
// it through Unwrap would run that code on whichever goroutine formats the
// error, outside the recover that made this one. A caller that needs the
// exception matches it with errors.As, which As answers without rendering.
type scriptError struct {
	text      string
	exception *goja.Exception
	overflow  *goja.StackOverflowError
	// cause is the Go error a script threw with vm.NewGoError. It is safe to
	// expose: reading it runs Go code, not the script's, and a caller that
	// matched it with errors.Is before still does.
	cause error
}

func (e *scriptError) Error() string { return e.text }

func (e *scriptError) Unwrap() error { return e.cause }

// As fills target with the exception or the call-stack error this error stands
// for, so a caller can match either one without the error being rendered.
func (e *scriptError) As(target any) bool {
	if e.exception != nil {
		if p, ok := target.(**goja.Exception); ok {
			*p = e.exception
			return true
		}
	}
	if e.overflow != nil {
		if p, ok := target.(**goja.StackOverflowError); ok {
			*p = e.overflow
			return true
		}
	}
	return false
}

// unwrapException returns the Go error an exception carries, or nil when reading
// it throws: the value is the script's own object, and a Proxy trap or a getter
// in it runs here.
func unwrapException(exception *goja.Exception) (raised any, unwrapped error) {
	defer func() {
		if r := recover(); r != nil {
			raised, unwrapped = r, nil
		}
	}()
	return nil, exception.Unwrap()
}

// renderText renders an error whose text runs script code, and falls back to
// fixed text when that rendering throws again.
func renderText(render func() string, fallback string) (text string, raised any) {
	defer func() {
		if r := recover(); r != nil {
			text, raised = fallback, r
		}
	}()
	return render(), nil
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
