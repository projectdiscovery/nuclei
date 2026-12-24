// Package compiler provides a compiler for the goja runtime.
package compiler

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/errkit"
	stringsutil "github.com/projectdiscovery/utils/strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

var (
	// ErrJSExecDeadline is the error returned when allotted time for script execution exceeds
	ErrJSExecDeadline = errkit.New("js engine execution deadline exceeded").SetKind(errkit.ErrKindDeadline).Build()
)

// Compiler provides a runtime to execute goja runtime
// based javascript scripts efficiently while also
// providing them access to custom modules defined in libs/.
type Compiler struct{}

// New creates a new compiler for the goja runtime.
func New() *Compiler {
	return &Compiler{}
}

// ExecuteOptions provides options for executing a script.
type ExecuteOptions struct {
	// ExecutionId is the id of the execution
	ExecutionId string

	// Callback can be used to register new runtime helper functions
	// ex: export etc
	Callback func(runtime *goja.Runtime) error

	// Cleanup is extra cleanup function to be called after execution
	Cleanup func(runtime *goja.Runtime)

	// Source is original source of the script
	Source *string

	TimeoutVariants *types.Timeouts

	// ProxyURL is the HTTP(S) proxy URL for JS net dials via HTTP CONNECT.
	// SOCKS proxies are handled by fastdialer and must not be set here.
	ProxyURL string

	// CustomHeaders contains global CLI headers for the nuclei/http module.
	// Raw nuclei/net connections construct their own wire payloads and do not
	// consume these headers.
	CustomHeaders []string

	// Manually exported objects
	exports map[string]interface{}
}

// ExecuteArgs is the arguments to pass to the script.
type ExecuteArgs struct {
	Args        map[string]interface{} //these are protocol variables
	TemplateCtx map[string]interface{} // templateCtx contains template scoped variables
}

// Map returns a merged map of the TemplateCtx and Args fields.
func (e *ExecuteArgs) Map() map[string]interface{} {
	return generators.MergeMaps(e.TemplateCtx, e.Args)
}

// NewExecuteArgs returns a new execute arguments.
func NewExecuteArgs() *ExecuteArgs {
	return &ExecuteArgs{
		Args:        make(map[string]interface{}),
		TemplateCtx: make(map[string]interface{}),
	}
}

// ExecuteResult is the result of executing a script.
type ExecuteResult map[string]interface{}

// Map returns the map representation of the ExecuteResult
func (e ExecuteResult) Map() map[string]interface{} {
	if e == nil {
		return make(map[string]interface{})
	}
	return e
}

// NewExecuteResult returns a new execute result instance
func NewExecuteResult() ExecuteResult {
	return make(map[string]interface{})
}

// GetSuccess returns whether the script was successful or not.
func (e ExecuteResult) GetSuccess() bool {
	if e == nil {
		return false
	}
	val, ok := e["success"].(bool)
	if !ok {
		return false
	}
	return val
}

// ExecuteWithOptions executes a script with the provided options.
func (c *Compiler) ExecuteWithOptions(ctx context.Context, program *goja.Program, args *ExecuteArgs, opts *ExecuteOptions) (ExecuteResult, error) {
	if opts == nil {
		opts = &ExecuteOptions{}
	}
	if args == nil {
		args = NewExecuteArgs()
	}
	// handle nil maps
	if args.TemplateCtx == nil {
		args.TemplateCtx = make(map[string]interface{})
	}
	if args.Args == nil {
		args.Args = make(map[string]interface{})
	}
	// merge all args into templatectx
	args.TemplateCtx = generators.MergeMaps(args.TemplateCtx, args.Args)

	// execute the script
	results, err := ExecuteProgram(ctx, program, args, opts)
	if err != nil {
		if val, ok := err.(*goja.Exception); ok {
			if x := val.Unwrap(); x != nil {
				err = x
			} else if thrown := val.Value(); thrown != nil {
				// report what the script threw without the position goja
				// appends (" at <eval>:12:3(45)"). The value is converted
				// once: a script's toString may behave differently on a
				// second call.
				msg := thrown.String()
				gologger.Debug().Msgf("javascript exception: %s", msg)
				err = errors.New(msg)
			}
		}
		e := NewExecuteResult()
		e["error"] = err.Error()
		return e, err
	}
	var res ExecuteResult
	if opts.exports != nil {
		res = opts.exports
		opts.exports = nil
	} else {
		res = NewExecuteResult()
	}
	res["response"] = results.Export()
	res["success"] = results.ToBoolean()
	return res, nil
}

// settleScriptResult resolves the value a script returned when that value is a
// promise: a rejection becomes the execution error, a promise that never
// settled is an error of its own, and a fulfilled promise contributes the value
// it was fulfilled with. Any other value is returned unchanged.
func settleScriptResult(runtime *goja.Runtime, value goja.Value) (goja.Value, error) {
	if value == nil || value.ExportType() != promiseType {
		return value, nil
	}
	promise, ok := value.Export().(*goja.Promise)
	if !ok {
		return value, nil
	}
	switch promise.State() {
	case goja.PromiseStateRejected:
		return nil, rejectedPromiseError(runtime, promise.Result())
	case goja.PromiseStatePending:
		return nil, fmt.Errorf("script returned a promise that never settled")
	}
	if settled := promise.Result(); settled != nil {
		return settled, nil
	}
	return goja.Undefined(), nil
}

var promiseType = reflect.TypeOf((*goja.Promise)(nil))

func rejectedPromiseError(runtime *goja.Runtime, reason goja.Value) error {
	return fmt.Errorf("script returned a rejected promise: %s", promiseReason(runtime, reason))
}

// promiseReason renders the reason a promise was rejected with, using the
// value's string form so a rejected Error keeps its message. Converting the
// reason runs user code (toString/valueOf), so it must go through Runtime.Try
// and stay inside the session while the runtime is still usable.
func promiseReason(runtime *goja.Runtime, reason goja.Value) string {
	if reason == nil || goja.IsNull(reason) || goja.IsUndefined(reason) {
		return "no reason given"
	}
	var rendered string
	if ex := runtime.Try(func() {
		rendered = reason.String()
	}); ex != nil {
		// Formatting the exception itself runs user code on its value, which
		// can throw again, so keep that conversion inside Try too.
		if formatErr := runtime.Try(func() {
			rendered = ex.Error()
		}); formatErr != nil {
			return "unprintable rejection reason"
		}
	}
	return rendered
}

// if the script uses export/ExportAS tokens then we can run it in IIFE mode
// but if not we can't run it
func CanRunAsIIFE(script string) bool {
	return stringsutil.ContainsAny(script, exportAsToken, exportToken)
}

// SourceIIFEMode is a mode where the script is wrapped in a function and compiled.
// This is used when the script is not exported or exported as a function.
func SourceIIFEMode(script string, strict bool) (*goja.Program, error) {
	val := fmt.Sprintf(`
		(function() {
			%s
		})()
	`, script)
	return goja.Compile("", val, strict)
}

// SourceAutoMode is a mode where the script is wrapped in a function and compiled.
// This is used when the script is exported or exported as a function.
func SourceAutoMode(script string, strict bool) (*goja.Program, error) {
	if !CanRunAsIIFE(script) {
		// this will not be run in a pooled runtime
		return goja.Compile("", script, strict)
	}
	val := fmt.Sprintf(`
		(function() {
			%s
		})()
	`, script)
	return goja.Compile("", val, strict)
}

// executionTimeout also bounds admission, with a fresh budget after a slot is acquired.
// A caller deadline remains the overall limit across both phases.
// The returned context is always cancelled when the script is done, with or
// without a timeout, so sockets and listeners tied to it are closed too.
func executionTimeout(ctx context.Context, opts *ExecuteOptions) (context.Context, context.CancelFunc) {
	if opts == nil || opts.TimeoutVariants == nil {
		return context.WithCancel(ctx)
	}
	return context.WithTimeoutCause(ctx, opts.TimeoutVariants.JsCompilerExecutionTimeout, ErrJSExecDeadline)
}
