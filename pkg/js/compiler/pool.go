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
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libcrypto"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libdcerpc"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libdcom"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libfs"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libftp"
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
	var falsyReturn bool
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
			if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
				return runtime.ToValue(buff.String()), nil
			}
			// Keep explicit falsy return values (false, 0, -0, NaN, 0n, "")
			// unstringified so result.ToBoolean() stays false instead of
			// flipping to true on strings like "false", "0", or "NaN".
			if !val.ToBoolean() {
				if buff.Len() == 0 {
					return val, nil
				}
				// a script that exported output keeps it in response, but its
				// falsy last value still makes the run unsuccessful
				falsyReturn = true
			}
			exported := val.Export()
			if exported != nil {
				// append last value to output
				buff.WriteString(stringifyExported(val, exported, runtime))
			}
			// and return it as result
			return runtime.ToValue(buff.String()), nil
		},
		returnRuntime: func(runtime *goja.Runtime) {
			// a runtime that cannot be given a global object of its own cannot be
			// cleaned either, so it is not reused.
			if _, ok := pooledBaseline(runtime); ok {
				gojapool.Put(runtime)
			}
		},
		releaseSlot:          pooljsc.Done,
		releaseAbandonedSlot: pooljsc.Done,
		onAbandon: func(err error) {
			gologger.Warning().Msgf("js runtime did not terminate after interrupt; abandoning it to avoid concurrent use: %s", err)
		},
	})
	val, err := session.run()
	if err == nil && falsyReturn {
		opts.resultSuccess = false
	}
	return val, err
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
				// the event encoder writes every element, so a value it cannot
				// write is refused here rather than reaching a caller that
				// formats the list itself: the code protocol's pre-condition
				// stringifies an export with types.ToString, which a value the
				// encoder cannot walk would take down with it
				if _, err := json.Marshal(elements[i]); err != nil {
					panic(runtime.ToValue(fmt.Sprintf("ExportAsList cannot export an element the event encoder cannot write: %s", err)))
				}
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

const (
	pooledBaselineKey = "__nuclei_pooled_baseline"
	globalThisName    = "globalThis"
	requireGlobalName = "require"
)

// freezeSharedIntrinsicsProgram freezes everything a pooled runtime shares with
// every execution that runs on it. A pooled runtime outlives the script that
// runs on it, so anything a script can reach that is not frozen is state the
// next script would inherit.
var freezeSharedIntrinsicsProgram = goja.MustCompile("freeze_intrinsics.js", `(function() {
	var seen = new Set();
	function freezeObj(o) {
		if (!o || (typeof o !== 'object' && typeof o !== 'function') || seen.has(o)) return;
		seen.add(o);
		try { Object.freeze(o); } catch (e) {}
		// the prototype is shared as well: freezing an object does not freeze
		// what it inherits, and Object.prototype is not the only prototype in
		// the chain.
		try { freezeObj(Object.getPrototypeOf(o)); } catch (e) {}
		// and everything it holds: freezing Date does not freeze the function
		// stored in Date.now, and a script could leave a property on that one.
		var held;
		try { held = Object.getOwnPropertyNames(o).concat(Object.getOwnPropertySymbols(o)); } catch (e) { return; }
		for (var i = 0; i < held.length; i++) {
			var desc;
			try { desc = Object.getOwnPropertyDescriptor(o, held[i]); } catch (e) { continue; }
			if (!desc) continue;
			if ('value' in desc) {
				freezeObj(desc.value);
				continue;
			}
			// an accessor is a function of its own: freezing the object does not
			// freeze it, and reading o[key] would run the getter instead.
			freezeObj(desc.get);
			freezeObj(desc.set);
		}
	}
	// goja creates some intrinsic prototypes only when first used. Create them
	// now, before the walk, so they are frozen with the rest of the intrinsics.
	var lazy = [];
	function created(o) {
		if (o && (typeof o === 'object' || typeof o === 'function')) lazy.push(o);
	}
	try { created(Object.getPrototypeOf([][Symbol.iterator]())); } catch (e) {}
	try { created(Object.getPrototypeOf((new Map()).entries())); } catch (e) {}
	try { created(Object.getPrototypeOf((new Set()).values())); } catch (e) {}
	try { created(Object.getPrototypeOf(""[Symbol.iterator]())); } catch (e) {}
	try { created(Object.getPrototypeOf("".matchAll(/x/g))); } catch (e) {}
	try { created(Object.getPrototypeOf([].values().map(function(x) { return x; }))); } catch (e) {}
	try { created(Object.getPrototypeOf(Iterator.from({ next: function() { return { done: true }; } }))); } catch (e) {}
	try { created(async function() {}); } catch (e) {}
	try { created(function*() {}); } catch (e) {}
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
			// the constructor as well, so a rewritten static, such as Date.now, does
			// not outlive the execution that rewrote it.
			freezeObj(v);
		}
	}
	freezeObj(Object.prototype);
	freezeObj(Function.prototype);
	for (var i = 0; i < lazy.length; i++) freezeObj(lazy[i]);
	// exports holds the helpers the native scripts registered, and an execution
	// reads them through the prototype of its global object, so it is frozen like
	// the globals are.
	freezeObj(exports);
	// the globals themselves stay reachable from an execution, through the
	// prototype of its global object, so they are frozen too: a write there fails
	// rather than leaving state behind for the next execution.
	freezeObj(globalThis);
})();`, false)

func initPooledRuntime(runtime *goja.Runtime) {
	// The registry the runtime was created with has done its work by now: it
	// loaded the console module and the native scripts. Dropping the reference
	// keeps it, and the modules it caches, out of reach of the executions that
	// follow, each of which installs a registry of its own.
	_ = runtime.GlobalObject().Delete(requireGlobalName)
	if _, err := runtime.RunProgram(freezeSharedIntrinsicsProgram); err != nil {
		return
	}
	// The globals the runtime is created with stay on the baseline object. Every
	// execution runs on a global object of its own in front of it, so the next
	// execution starts by swapping the baseline back rather than by walking every
	// global to find what the last script changed.
	runtime.SetContextValue(pooledBaselineKey, runtime.GlobalObject())
}

// beginPooledRun gives one execution a global object of its own, in front of the
// runtime's baseline. A script that writes a global writes it here, and the
// baseline is left as it was, so nothing has to be cleaned up afterwards and
// one script cannot see what another one wrote. The baseline is frozen, so a
// script that reaches it through the prototype of its global object cannot write
// to it either.
func beginPooledRun(runtime *goja.Runtime) bool {
	baseline, ok := pooledBaseline(runtime)
	if !ok {
		return false
	}
	runObject := runtime.CreateObject(baseline)
	// the module registry of an execution is installed here, over a placeholder,
	// so the execution gets modules of its own rather than the ones an earlier
	// execution left in the runtime's registry.
	if err := runObject.DefineDataProperty(requireGlobalName, goja.Undefined(), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE); err != nil {
		return false
	}
	// globalThis of this execution is the object in front, and like the one the
	// runtime was created with it does not show up in a for-in over the globals.
	if err := runObject.DefineDataProperty(globalThisName, runObject, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_FALSE); err != nil {
		return false
	}
	runtime.SetGlobalObject(runObject)
	return true
}

// pooledBaseline returns the global object the runtime was created with.
func pooledBaseline(runtime *goja.Runtime) (*goja.Object, bool) {
	raw, ok := runtime.GetContextValue(pooledBaselineKey)
	if !ok {
		return nil, false
	}
	baseline, ok := raw.(*goja.Object)
	if !ok || baseline == nil {
		return nil, false
	}
	return baseline, true
}

// endPooledRun puts the runtime's baseline back as its global object, dropping
// everything the execution wrote.
func endPooledRun(runtime *goja.Runtime) bool {
	baseline, ok := pooledBaseline(runtime)
	if !ok {
		return false
	}
	runtime.SetGlobalObject(baseline)
	return true
}

func createNewRuntime() *goja.Runtime {
	runtime := newRuntimeBase()
	initPooledRuntime(runtime)
	return runtime
}

// createNewUnpooledRuntime builds a runtime for a single execution that is
// discarded afterwards. It carries no baseline: its global object is the one the
// runtime was created with, so an execution on it behaves as it always has,
// including assigning to the name of a built-in global.
func createNewUnpooledRuntime() *goja.Runtime {
	return newRuntimeBase()
}

func newRuntimeBase() *goja.Runtime {
	runtime := protocolstate.NewJSRuntime()
	enableRequire(runtime)
	// by default import below modules every time
	_ = runtime.Set("console", require.Require(runtime, console.ModuleName))

	// Register embedded javascript helpers
	if err := global.RegisterNativeScripts(runtime); err != nil {
		gologger.Error().Msgf("Could not register scripts: %s\n", err)
	}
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
	return stringifyExported(gojaValue, gojaValue.Export(), runtime)
}

// stringifyExported converts an already exported value to string, so callers
// that inspected the exported value do not export it a second time and run getters twice.
func stringifyExported(gojaValue goja.Value, value interface{}, runtime *goja.Runtime) string {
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
