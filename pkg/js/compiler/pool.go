package compiler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja_nodejs/console"
	"github.com/projectdiscovery/goja_nodejs/require"
	"github.com/projectdiscovery/gologger"
	stringsutil "github.com/projectdiscovery/utils/strings"
	syncutil "github.com/projectdiscovery/utils/sync"

	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libbytes"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libcompress"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libdcerpc"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libdcom"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libfs"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libgrpc"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libhash"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libhttp"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libikev2"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libipmi"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libkerberos"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libkrbforge"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libkrbroast"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libldap"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libmqtt"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libmssql"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libmysql"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libnet"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/liboracle"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libpop3"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libpostgres"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/librdp"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libredis"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/librsync"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libscmr"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libsecretsdump"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libsmb"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libsmtp"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libssh"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libstructs"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libtelnet"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libtsch"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libvnc"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libwebsocket"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libwmi"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/global"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/goconsole"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

const (
	exportToken   = "Export"
	exportAsToken = "ExportAs"
)

// errRuntimeTerminationTimeout is returned by session when the
// goroutine running goja.Runtime.RunProgram fails to terminate within the
// grace period after an interrupt was raised. When this error is returned
// the runtime MUST NOT be touched (no cleanup, no reuse, no Put back to
// the pool) because the orphaned goroutine is still operating on it; any
// concurrent access would race with goja's per-runtime state and can
// trigger a fatal "concurrent map read and map write" runtime panic.
//
// See https://github.com/projectdiscovery/nuclei/issues/7376.
var errRuntimeTerminationTimeout = errors.New("nuclei js runtime: program failed to terminate after interrupt")

var (
	lazyRegistryInit = sync.OnceFunc(func() {
		// autoregister console node module with default printer it uses gologger backend
		require.RegisterNativeModule(console.ModuleName, console.RequireWithPrinter(goconsole.NewGoConsolePrinter()))
	})
	pooljsc    *syncutil.AdaptiveWaitGroup
	lazySgInit = sync.OnceFunc(func() {
		size := GetPoolingJsVmConcurrency()
		pooljsc, _ = syncutil.New(syncutil.WithSize(size))
		pooljscSize.Store(int64(size))
	})
	// pooljscSize is the size the pool was last given. It is read on every
	// admission, while the wait group's own Size field is only safe to read
	// under its lock.
	pooljscSize   atomic.Int64
	resizeMu      sync.Mutex
	sgResizeCheck = func(ctx context.Context) {
		// resize check point
		target := GetPoolingJsVmConcurrency()
		if pooljscSize.Load() == int64(target) {
			return
		}
		resizeMu.Lock()
		defer resizeMu.Unlock()
		if pooljscSize.Load() == int64(target) {
			return
		}
		if err := pooljsc.Resize(ctx, target); err != nil {
			gologger.Warning().Msgf("Could not resize workpool: %s\n", err)
			return
		}
		pooljscSize.Store(int64(target))
	}
)

var gojapool = &sync.Pool{
	New: func() interface{} {
		return createNewRuntime()
	},
}

// ExecuteProgram executes a compiled program with the default options.
// it delegates if a particular program should run in a pooled or non-pooled runtime
func ExecuteProgram(ctx context.Context, p *goja.Program, args *ExecuteArgs, opts *ExecuteOptions) (goja.Value, error) {
	if opts == nil {
		opts = &ExecuteOptions{}
	}
	if opts.Source == nil {
		// not-recommended anymore
		return executeWithoutPooling(ctx, p, args, opts)
	}
	if !stringsutil.ContainsAny(*opts.Source, exportAsToken, exportToken) {
		// not-recommended anymore
		return executeWithoutPooling(ctx, p, args, opts)
	}
	return executeWithPoolingProgram(ctx, p, args, opts)
}

// executes the actual js program
func executeWithPoolingProgram(ctx context.Context, p *goja.Program, args *ExecuteArgs, opts *ExecuteOptions) (goja.Value, error) {
	if opts == nil {
		opts = &ExecuteOptions{}
	}
	// Bound concurrent JS executions via pooljsc; executed runtimes are not
	// returned to gojapool so state cannot leak across templates.
	lazySgInit()
	// Bound admission separately so queue time does not consume execution time.
	queueCtx, cancelQueue := executionTimeout(ctx, opts)
	defer cancelQueue()
	sgResizeCheck(queueCtx)
	if err := pooljsc.AddWithContext(queueCtx); err != nil {
		return nil, err
	}

	cancelQueue()
	ctx, cancel := executionTimeout(ctx, opts)
	defer cancel()

	runtime := gojapool.Get().(*goja.Runtime)

	var buff bytes.Buffer
	opts.exports = make(map[string]interface{})

	session := newSession(sessionConfig{
		ctx:     ctx,
		runtime: runtime,
		program: p,
		args:    args,
		opts:    opts,
		prepareRuntime: func(runtime *goja.Runtime) error {
			registerExportHelpers(runtime, opts, &buff)
			return nil
		},
		cleanupRuntime: func(runtime *goja.Runtime) {
			_ = runtime.GlobalObject().Delete(exportAsToken)
			_ = runtime.GlobalObject().Delete(exportToken)
		},
		finalizeResult: func(runtime *goja.Runtime, val goja.Value) (goja.Value, error) {
			if val.Export() != nil {
				// append last value to output
				buff.WriteString(stringify(val, runtime))
			}
			// and return it as result
			return runtime.ToValue(buff.String()), nil
		},
		returnRuntime: func(runtime *goja.Runtime) {
			if resetPooledRuntime(runtime) {
				gojapool.Put(runtime)
			}
		},
		releaseSlot:          pooljsc.Done,
		releaseAbandonedSlot: pooljsc.Done,
		onAbandon: func(err error) {
			gologger.Warning().Msgf("js runtime did not terminate after interrupt; abandoning it to avoid concurrent use: %s", err)
		},
	})
	return session.run()
}

func registerExportHelpers(runtime *goja.Runtime, opts *ExecuteOptions, buff *bytes.Buffer) {
	// register export functions
	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name:        "Export", // we use string instead of const for documentation generation
		Signatures:  []string{"Export(value any)"},
		Description: "Converts a given value to a string and is appended to output of script",
		FuncDecl: func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value {
			if len(call.Arguments) == 0 {
				return goja.Null()
			}
			for _, arg := range call.Arguments {
				if out := stringify(arg, runtime); out != "" {
					buff.WriteString(out)
				}
			}
			return goja.Null()
		},
	})
	// register exportAs function
	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name:        "ExportAs", // Export
		Signatures:  []string{"ExportAs(key string,value any)"},
		Description: "Exports given value with specified key and makes it available in DSL and response",
		FuncDecl: func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value {
			if len(call.Arguments) != 2 {
				// this is how goja expects errors to be returned
				// and internally it is done same way for all errors
				panic(runtime.ToValue("ExportAs expects 2 arguments"))
			}
			key := call.Argument(0).String()
			value := call.Argument(1)
			opts.exports[key] = stringify(value, runtime)
			return goja.Null()
		},
	})
	// register ExportAsList function
	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name:        "ExportAsList",
		Signatures:  []string{"ExportAsList(key string,value any)"},
		Description: "Exports an array with the specified key, keeping its elements, so the protocol emits one event per element",
		FuncDecl: func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value {
			if len(call.Arguments) != 2 {
				panic(runtime.ToValue("ExportAsList expects 2 arguments"))
			}
			key := call.Argument(0).String()
			exported := call.Argument(1).Export()
			value := reflect.ValueOf(exported)
			if !value.IsValid() || value.Kind() != reflect.Slice {
				// an event per element needs a value that has elements
				panic(runtime.ToValue("ExportAsList expects an array as its second argument"))
			}
			elements := make([]interface{}, value.Len())
			array := call.Argument(1).ToObject(runtime)
			for i := range elements {
				elements[i] = exportedListElement(array.Get(fmt.Sprintf("%d", i)), runtime)
			}
			opts.exports[key] = ExportedList(elements)
			return goja.Null()
		},
	})
}

// Internal purposes i.e generating bindings
func InternalGetGeneratorRuntime() *goja.Runtime {
	runtime := gojapool.Get().(*goja.Runtime)
	return runtime
}

func enableRequire(runtime *goja.Runtime) {
	lazyRegistryInit()
	_ = require.NewRegistry(require.WithLoader(newSourceLoader(runtime))).Enable(runtime)
}

func newSourceLoader(runtime *goja.Runtime) require.SourceLoader {
	return func(path string) ([]byte, error) {
		executionID := ""
		if value, ok := runtime.GetContextValue("executionId"); ok {
			if id, ok := value.(string); ok {
				executionID = id
			}
		}

		normalizedPath, err := protocolstate.NormalizePathWithExecutionId(executionID, path)
		if err != nil {
			return nil, err
		}

		return require.DefaultSourceLoader(normalizedPath)
	}
}

const pooledBaselineKey = "__nuclei_pooled_baseline"

var freezeSharedIntrinsicsProgram = goja.MustCompile("freeze_intrinsics.js", `(function() {
	var seen = new Set();
	function freezeObj(o) {
		if (!o || (typeof o !== 'object' && typeof o !== 'function') || seen.has(o)) return;
		seen.add(o);
		try { Object.freeze(o); } catch (e) {}
	}
	var skip = { globalThis: true, exports: true, require: true };
	var names = Object.getOwnPropertyNames(globalThis);
	for (var i = 0; i < names.length; i++) {
		var name = names[i];
		if (skip[name]) continue;
		var desc = Object.getOwnPropertyDescriptor(globalThis, name);
		if (!desc || !('value' in desc)) continue;
		var v = desc.value;
		if (v && (typeof v === 'function' || typeof v === 'object')) {
			if (v.prototype) freezeObj(v.prototype);
			if (typeof v === 'object') freezeObj(v);
		}
	}
	freezeObj(Object.prototype);
	freezeObj(Function.prototype);
})();`, false)

func initPooledRuntime(runtime *goja.Runtime) {
	if _, err := runtime.RunProgram(freezeSharedIntrinsicsProgram); err != nil {
		return
	}
	g := runtime.GlobalObject()
	names := g.GetOwnPropertyNames()
	baseline := make(map[string]goja.Value, len(names))
	for _, k := range names {
		if k == "require" {
			continue
		}
		baseline[k] = g.Get(k)
	}
	runtime.SetContextValue(pooledBaselineKey, baseline)
}

// resetPooledRuntime strips per-run mutations from globalThis and restores any
// overwritten baseline globals. It returns false if the runtime was mutated in
// a way that cannot be cleanly undone (e.g. non-configurable properties or
// Object.preventExtensions(globalThis)), signalling the caller to discard it.
func resetPooledRuntime(runtime *goja.Runtime) bool {
	raw, ok := runtime.GetContextValue(pooledBaselineKey)
	if !ok {
		return false
	}
	baseline, ok := raw.(map[string]goja.Value)
	if !ok {
		return false
	}
	g := runtime.GlobalObject()
	for _, k := range g.GetOwnPropertyNames() {
		if k == "require" {
			continue
		}
		if _, inBase := baseline[k]; !inBase {
			if err := g.Delete(k); err != nil {
				return false
			}
			if g.Get(k) != nil {
				return false
			}
		}
	}
	for _, sym := range g.Symbols() {
		if err := g.DeleteSymbol(sym); err != nil {
			return false
		}
	}
	if len(g.Symbols()) != 0 {
		return false
	}
	for k, bv := range baseline {
		cur := g.Get(k)
		if cur == nil || (bv != nil && !cur.SameAs(bv)) {
			if err := g.Set(k, bv); err != nil {
				return false
			}
		}
	}
	// Verify globalThis is still extensible so the next run can bind args.
	const extProbe = "__nuclei_ext_probe"
	if err := g.Set(extProbe, true); err != nil {
		return false
	}
	if err := g.Delete(extProbe); err != nil {
		return false
	}
	return g.Get(extProbe) == nil
}

func createNewRuntime() *goja.Runtime {
	runtime := protocolstate.NewJSRuntime()
	enableRequire(runtime)
	// by default import below modules every time
	_ = runtime.Set("console", require.Require(runtime, console.ModuleName))

	// Register embedded javascript helpers
	if err := global.RegisterNativeScripts(runtime); err != nil {
		gologger.Error().Msgf("Could not register scripts: %s\n", err)
	}
	initPooledRuntime(runtime)
	return runtime
}

// exportedListElement is what a list export keeps for one element of the array.
// A string and bytes are kept as they are, and a struct is encoded as the script
// sees it, so its fields keep the names the script and ExportAs use instead of
// the json tags json.Marshal would write.
func exportedListElement(element goja.Value, runtime *goja.Runtime) interface{} {
	// A hole in the exported array has no value at that index, and reading it
	// gives nil rather than undefined: it is a null element, not a panic.
	if element == nil {
		return ExportedJSON("null")
	}
	exported := element.Export()
	switch typed := exported.(type) {
	case string:
		return typed
	case []byte:
		return typed
	case nil:
		return ExportedJSON("null")
	}
	if !isStructValue(exported) {
		return exported
	}
	jsonStringify, ok := goja.AssertFunction(runtime.Get("JSON").ToObject(runtime).Get("stringify"))
	if !ok {
		return exported
	}
	encoded, err := jsonStringify(goja.Undefined(), element)
	if err != nil {
		return exported
	}
	return ExportedJSON(encoded.String())
}

// isStructValue reports whether a value is a struct or a pointer to one, the
// values json.Marshal writes with their json tags.
func isStructValue(value interface{}) bool {
	kind := reflect.TypeOf(value).Kind()
	if kind == reflect.Struct {
		return true
	}
	return kind == reflect.Pointer && reflect.ValueOf(value).Elem().Kind() == reflect.Struct
}

// stringify converts a given value to string
// if its a struct it will be marshalled to json
func stringify(gojaValue goja.Value, runtime *goja.Runtime) string {
	value := gojaValue.Export()
	if value == nil {
		return ""
	}
	kind := reflect.TypeOf(value).Kind()
	if kind == reflect.Struct || kind == reflect.Pointer && reflect.ValueOf(value).Elem().Kind() == reflect.Struct {
		// in this case we must use JSON.stringify to convert to string
		// because json.Marshal() utilizes json tags when marshalling
		// but goja has custom implementation of json.Marshal() which does not
		// since we have been using `to_json` in all our examples we must stick to it
		// marshal structs or struct pointers to json automatically
		jsonStringify, ok := goja.AssertFunction(runtime.Get("to_json"))
		if ok {
			result, err := jsonStringify(goja.Undefined(), gojaValue)
			if err == nil {
				return result.String()
			}
		}
		// unlikely but if to_json threw some error use native json.Marshal
		val := value
		if kind == reflect.Pointer {
			val = reflect.ValueOf(value).Elem().Interface()
		}
		bin, err := json.Marshal(val)
		if err == nil {
			return string(bin)
		}
	}
	// for everything else stringify
	return fmt.Sprintf("%+v", value)
}
