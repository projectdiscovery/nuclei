package global

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
	jsnet "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/net"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	//go:embed js
	embedFS embed.FS

	//go:embed exports.js
	exports string
	// knownPorts is a list of known ports for protocols implemented in nuclei
	knowPorts = []string{"80", "443", "8080", "8081", "8443", "53"}
)

// default imported modules
// there might be other methods to achieve this
// but this is most straightforward
// timeOrigin is the reference point of performance.now().
var timeOrigin = time.Now()

var (
	defaultImports = `
	  var structs = require("nuclei/structs");
	  var bytes = require("nuclei/bytes");
	`
)

// initBuiltInFunc initializes runtime with builtin functions
func initBuiltInFunc(runtime *goja.Runtime) {

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name:        "Rand",
		Signatures:  []string{"Rand(n int) Uint8Array"},
		Description: "Rand returns a Uint8Array of n cryptographically random bytes",
		FuncDecl: func(n int) (jsutils.Uint8Array, error) {
			if err := jsutils.CheckAllocation(int64(n), "random byte count"); err != nil {
				return nil, err
			}
			b := make([]byte, n)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			return jsutils.NewUint8Array(runtime, b)
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "RandInt",
		Signatures: []string{
			"RandInt() int",
			"RandInt(max int) int",
			"RandInt(min int, max int) int",
		},
		Description: "RandInt returns a random non-negative int, or one in [0, max) or [min, max) when bounds are given",
		FuncDecl:    randInt,
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "log",
		Signatures: []string{
			"log(msg string)",
			"log(msg map[string]interface{})",
		},
		Description: "log prints given input to stdout with [JS] prefix for debugging purposes ",
		FuncDecl: func(call goja.FunctionCall) goja.Value {
			arg := call.Argument(0).Export()
			switch value := arg.(type) {
			case string:
				gologger.DefaultLogger.Print().Msgf("[%v] %v", aurora.BrightCyan("JS"), value)
			case map[string]interface{}:
				gologger.DefaultLogger.Print().Msgf("[%v] %v", aurora.BrightCyan("JS"), vardump.DumpVariables(value))
			default:
				gologger.DefaultLogger.Print().Msgf("[%v] %v", aurora.BrightCyan("JS"), value)
			}
			return call.Argument(0)
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "getNetworkPort",
		Signatures: []string{
			"getNetworkPort(port string, defaultPort string) string",
		},
		Description: "getNetworkPort registers defaultPort and returns defaultPort if it is a colliding port with other protocols",
		FuncDecl: func(call goja.FunctionCall) goja.Value {
			inputPort := call.Argument(0).String()
			if inputPort == "" || stringsutil.EqualFoldAny(inputPort, knowPorts...) {
				// if inputPort is empty or a know port of other protocol
				// return given defaultPort
				return call.Argument(1)
			}
			return call.Argument(0)
		},
	})

	// is port open check is port is actually open
	// it can be invoked as isPortOpen(host, port, [timeout])
	// where timeout is optional and defaults to 5 seconds
	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "isPortOpen",
		Signatures: []string{
			"isPortOpen(host string, port string, [timeout int]) bool",
		},
		Description: "isPortOpen checks if given TCP port is open on host. timeout is optional and defaults to 5 seconds",
		FuncDecl: func(ctx context.Context, host string, port string, timeout ...int) (bool, error) {
			if len(timeout) > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(timeout[0])*time.Second)
				defer cancel()
			}
			if host == "" || port == "" {
				return false, errkit.New("isPortOpen: host or port is empty")
			}

			conn, err := jsnet.Dial(ctx, "tcp", net.JoinHostPort(host, port))
			if err != nil {
				return false, err
			}
			_ = conn.Close()
			return true, nil
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "isUDPPortOpen",
		Signatures: []string{
			"isUDPPortOpen(host string, port string, [timeout int]) bool",
		},
		Description: "isUDPPortOpen sends an empty UDP datagram and reports the port closed when the host answers with ICMP port unreachable. A reply or no answer within the timeout (seconds, default 1) reports it open, since UDP cannot tell open from filtered.",
		FuncDecl: func(ctx context.Context, host string, port string, timeout ...int) (bool, error) {
			wait := time.Second
			if len(timeout) > 0 && timeout[0] > 0 {
				// the dial waits 5 seconds longer, so that sum must fit too
				if int64(timeout[0]) > (int64(1<<63-1)-int64(5*time.Second))/int64(time.Second) {
					return false, errkit.Newf("isUDPPortOpen: timeout is too large (got %d s)", timeout[0])
				}
				wait = time.Duration(timeout[0]) * time.Second
			}
			if host == "" || port == "" {
				return false, errkit.New("isUDPPortOpen: host or port is empty")
			}
			executionId, _ := ctx.Value("executionId").(string)
			dialer := protocolstate.GetDialersWithId(executionId)
			if dialer == nil {
				return false, errkit.New("dialers with executionId %s not found", executionId)
			}
			dialCtx, cancel := context.WithTimeout(ctx, wait+5*time.Second)
			defer cancel()
			conn, err := dialer.Fastdialer.Dial(dialCtx, "udp", net.JoinHostPort(host, port))
			if err != nil {
				return false, err
			}
			defer func() { _ = conn.Close() }()
			// a cancelled script ends the read instead of waiting out the timeout
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			if err := reportPortUnreachable(conn); err != nil {
				return false, err
			}

			// a UDP dial always succeeds: probe with an empty datagram and
			// wait for the ICMP port unreachable a closed port sends back,
			// which a connected UDP socket reports as an error
			_ = conn.SetDeadline(time.Now().Add(wait))
			if _, err := conn.Write(nil); err != nil {
				if portUnreachable(err) {
					return false, nil
				}
				return false, err
			}
			// a full-size buffer: Windows fails reads of datagrams larger
			// than the buffer instead of truncating them
			buf := make([]byte, 64<<10)
			_, err = conn.Read(buf)
			if ctx.Err() != nil {
				return false, errkit.Newf("isUDPPortOpen interrupted: %v", context.Cause(ctx))
			}
			var netErr net.Error
			switch {
			case err == nil:
				return true, nil
			case portUnreachable(err):
				return false, nil
			case errors.As(err, &netErr) && netErr.Timeout():
				// no answer: open or filtered
				return true, nil
			default:
				return false, err
			}
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "ToBytes",
		Signatures: []string{
			"ToBytes(...interface{}) Uint8Array",
		},
		Description: "ToBytes concatenates its arguments into a Uint8Array: numbers are bytes (0-255), strings are UTF-8, arrays are flattened and byte values (Uint8Array, Buffer) are copied",
		FuncDecl: func(call goja.FunctionCall) goja.Value {
			args := make([]any, 0, len(call.Arguments))
			for _, v := range call.Arguments {
				if goja.IsUndefined(v) || goja.IsNull(v) {
					continue
				}
				args = append(args, v)
			}
			data, err := jsutils.FlattenToBytes(args)
			if err != nil {
				panic(runtime.NewGoError(fmt.Errorf("invalid ToBytes argument: %w", err)))
			}
			out, err := jsutils.NewUint8Array(runtime, data)
			if err != nil {
				panic(runtime.NewGoError(err))
			}
			return out
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "ToString",
		Signatures: []string{
			"ToString(...interface{}) string",
		},
		Description: "ToString converts given input to string",
		FuncDecl: func(call goja.FunctionCall) goja.Value {
			var buff bytes.Buffer
			for _, v := range call.Arguments {
				exported := v.Export()
				if exported != nil {
					buff.WriteString(types.ToString(exported))
				}
			}
			return runtime.ToValue(buff.String())
		},
	})

	_ = gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
		Name: "sleep",
		Signatures: []string{
			"sleep(ms int)",
		},
		Description: "sleep pauses the script for ms milliseconds. It ends early with an error when the script times out",
		FuncDecl: func(ctx context.Context, ms int) error {
			if ms < 0 {
				return errkit.Newf("sleep: duration cannot be negative (got %d)", ms)
			}
			if int64(ms) > int64(1<<63-1)/int64(time.Millisecond) {
				return errkit.Newf("sleep: duration is too large (got %d ms)", ms)
			}
			timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return errkit.Newf("sleep interrupted: %v", context.Cause(ctx))
			case <-timer.C:
				return nil
			}
		},
	})

	// performance.now() returns milliseconds on a monotonic clock, for
	// timing-based checks
	performance := runtime.NewObject()
	_ = performance.Set("now", func() float64 {
		return float64(time.Since(timeOrigin).Nanoseconds()) / 1e6
	})
	_ = runtime.Set("performance", performance)

	// register additional helpers
	registerAdditionalHelpers(runtime)
}

// RegisterNativeScripts are js scripts that were added for convenience
// and abstraction purposes we execute them in every runtime and make them
// available for use in any js script
// see: scripts/ for examples
func RegisterNativeScripts(runtime *goja.Runtime) error {
	initBuiltInFunc(runtime)

	dirs, err := embedFS.ReadDir("js")
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		if dir.IsDir() {
			continue
		}
		// embeds have / as path separator (on all os)
		contents, err := embedFS.ReadFile("js" + "/" + dir.Name())
		if err != nil {
			return err
		}
		// run all built in js helper functions or scripts
		_, err = runtime.RunString(string(contents))
		if err != nil {
			return err
		}
	}
	// exports defines the exports object
	_, err = runtime.RunString(exports)
	if err != nil {
		return err
	}

	// import default modules
	_, err = runtime.RunString(defaultImports)
	if err != nil {
		return errkit.Wrapf(err, "could not import default modules %v", defaultImports)
	}

	return nil
}

// maxSafeInteger is 2^53, the end of the range where javascript numbers hold
// every integer exactly.
const maxSafeInteger = int64(1) << 53

// randInt returns a random int64 from crypto/rand: a non-negative value below
// 2^53 without arguments, otherwise one in [0, max) or [min, max). Bounds stay
// within +-2^53 so the result reaches javascript without rounding, which could
// otherwise turn it into the excluded upper bound.
func randInt(bounds ...int64) (int64, error) {
	lo, hi := int64(0), maxSafeInteger
	switch len(bounds) {
	case 0:
	case 1:
		hi = bounds[0]
	case 2:
		lo, hi = bounds[0], bounds[1]
	default:
		return 0, fmt.Errorf("expected at most 2 arguments (min, max) for RandInt, got %d", len(bounds))
	}
	if hi <= lo {
		return 0, fmt.Errorf("max (%d) must be greater than min (%d) for RandInt", hi, lo)
	}
	if lo < -maxSafeInteger || hi > maxSafeInteger {
		return 0, fmt.Errorf("RandInt bounds must be within +-2^53 (%d), the range javascript numbers hold exactly", maxSafeInteger)
	}
	span := new(big.Int).Sub(big.NewInt(hi), big.NewInt(lo))
	n, err := rand.Int(rand.Reader, span)
	if err != nil {
		return 0, err
	}
	return n.Add(n, big.NewInt(lo)).Int64(), nil
}
