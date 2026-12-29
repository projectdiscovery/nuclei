// Package compiler provides a compiler for the goja runtime.
package compiler

import (
	"context"
	"fmt"
	"reflect"

	"github.com/projectdiscovery/goja"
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

	// exportedResult is the value the script returned, as a Go value, and
	// resultSuccess its boolean form. The session fills both in the goroutine
	// that ran the script: exporting the result runs the script's getters, so
	// it has to stay under the recover and the execution timeout that only
	// cover that goroutine.
	exportedResult any
	resultSuccess  bool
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
	_, err := ExecuteProgram(ctx, program, args, opts)
	if err != nil {
		// the error's text was taken in the goroutine that ran the script, so
		// nothing here runs the script's own code again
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
	res["response"] = opts.exportedResult
	res["success"] = opts.resultSuccess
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

// SourceIIFEMode compiles a script for the pooled path. A script that calls
// Export or ExportAs is wrapped in a function. Any other script compiles as it
// is, and gets the wrapper only when it doesn't compile without one, such as a
// script with a top-level return.
func SourceIIFEMode(script string, strict bool) (*goja.Program, error) {
	// A function body drops the completion value of its last statement, which is
	// the result of the same script on the plain path, so a pooled script that
	// ends on an expression would return nothing where the plain path returns it.
	// A script that never calls an export helper is only pooled because the token
	// appears in its text, in a comment or a name, so it runs as it is and keeps
	// that value. A script that does export keeps the wrapper: Export writes the
	// output, and the value of a trailing statement must not be appended to it.
	if !callsAnExportHelper(script) {
		if program, err := goja.Compile("", script, strict); err == nil {
			return program, nil
		}
	}
	val := fmt.Sprintf(`
		(function() {
			%s
		})()
	`, script)
	return goja.Compile("", val, strict)
}

// callsAnExportHelper reports whether a script calls Export or ExportAs, rather
// than only carrying the token in its text. The call is found outside strings and
// comments, so whitespace or a comment between the helper's name and its opening
// parenthesis does not hide it: a script the wrapper is skipped for keeps the
// completion value of its last statement, and that value would be appended to
// what the helper already wrote.
func callsAnExportHelper(script string) bool {
	for i := 0; i < len(script); {
		switch c := script[i]; {
		case c == '/' && i+1 < len(script) && script[i+1] == '/':
			i = skipToLineEnd(script, i)
		case c == '/' && i+1 < len(script) && script[i+1] == '*':
			i = skipBlockComment(script, i)
		case c == '"' || c == '\'' || c == '`':
			i = skipString(script, i)
		case isIdentifierStart(c):
			start := i
			for i < len(script) && isIdentifierPart(script[i]) {
				i++
			}
			name := script[start:i]
			if name == exportToken || name == exportAsToken {
				if next := skipSpaceAndComments(script, i); next < len(script) && script[next] == '(' {
					return true
				}
			}
		default:
			i++
		}
	}
	return false
}

// skipSpaceAndComments returns the offset of the first byte at or after i that is
// neither whitespace nor part of a comment.
func skipSpaceAndComments(script string, i int) int {
	for i < len(script) {
		switch c := script[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(script) && script[i+1] == '/':
			i = skipToLineEnd(script, i)
		case c == '/' && i+1 < len(script) && script[i+1] == '*':
			i = skipBlockComment(script, i)
		default:
			return i
		}
	}
	return i
}

func skipToLineEnd(script string, i int) int {
	for i < len(script) && script[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(script string, i int) int {
	i += 2
	for i+1 < len(script) {
		if script[i] == '*' && script[i+1] == '/' {
			return i + 2
		}
		i++
	}
	return len(script)
}

func skipString(script string, i int) int {
	quote := script[i]
	i++
	for i < len(script) {
		switch script[i] {
		case '\\':
			i += 2
			continue
		case quote:
			return i + 1
		}
		i++
	}
	return len(script)
}

func isIdentifierStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentifierPart(c byte) bool {
	return isIdentifierStart(c) || (c >= '0' && c <= '9')
}

// SourceAutoMode is a mode where the script is wrapped in a function and compiled.
// This is used when the script is exported or exported as a function.
func SourceAutoMode(script string, strict bool) (*goja.Program, error) {
	if !CanRunAsIIFE(script) {
		// this will not be run in a pooled runtime
		return goja.Compile("", script, strict)
	}
	return SourceIIFEMode(script, strict)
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
