package dsl

import (
	"errors"
	"fmt"

	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/useragent"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	// ErrNetworkHelpersDisabled prevents context-free DSL evaluation from performing network I/O.
	ErrNetworkHelpersDisabled = errors.New("network DSL helpers require scan context")
	HelperFunctions           map[string]govaluate.ExpressionFunction
	FunctionNames             []string
	// knownPorts is a list of known ports for protocols implemented in nuclei
	knowPorts = []string{"80", "443", "8080", "8081", "8443", "53"}
)

func init() {
	_ = dsl.AddFunction(dsl.NewWithMultipleSignatures("resolve", []string{
		"(host string) string",
		"(format string) string",
	}, false, func(args ...interface{}) (interface{}, error) {
		return nil, ErrNetworkHelpersDisabled
	}))
	_ = dsl.AddFunction(dsl.NewWithMultipleSignatures("getNetworkPort", []string{
		"(Port string,defaultPort string) string)",
		"(Port int,defaultPort int) int",
	}, false, func(args ...interface{}) (interface{}, error) {
		if len(args) != 2 {
			return nil, dsl.ErrInvalidDslFunction
		}
		port := types.ToString(args[0])
		defaultPort := types.ToString(args[1])
		if port == "" || stringsutil.EqualFoldAny(port, knowPorts...) {
			return defaultPort, nil
		}
		return port, nil
	}))
	// cacheable is false on purpose: a cached result would return the same
	// user agent for the rest of the run, defeating the randomization.
	_ = dsl.AddFunction(dsl.NewWithSingleSignature("rand_user_agent", "() string", false, func(args ...interface{}) (interface{}, error) {
		if len(args) != 0 {
			return nil, dsl.ErrInvalidDslFunction
		}
		return useragent.PickRandom().Raw, nil
	}))

	// file() reads helper-file contents through Options.LoadHelperFile so the
	// same sandbox as payloads:/includes applies (templates dir, same-dir under
	// home, -lfa, hard-link rejection). Requires an EvalContext with Files set.
	registerFileHelper()

	dsl.PrintDebugCallback = func(args ...interface{}) error {
		gologger.Debug().Msgf("print_debug value: %s", fmt.Sprint(args...))
		return nil
	}

	HelperFunctions = dsl.HelperFunctions()
	// Network helpers require explicit scan authority. Never expose the
	// dependency implementations through the context-free registry, including aliases.
	for _, name := range []string{"resolve", "public_ip", "publicip", "jarm"} {
		HelperFunctions[name] = func(args ...interface{}) (interface{}, error) {
			return nil, fmt.Errorf("%s: %w", name, ErrNetworkHelpersDisabled)
		}
	}
	FunctionNames = dsl.GetFunctionNames(HelperFunctions)
}

type CompilationError struct {
	DslSignature string
	WrappedError error
}

func (e *CompilationError) Error() string {
	return fmt.Sprintf("could not compile DSL expression %q: %v", e.DslSignature, e.WrappedError)
}

func (e *CompilationError) Unwrap() error {
	return e.WrappedError
}

func GetPrintableDslFunctionSignatures(noColor bool) string {
	return dsl.GetPrintableDslFunctionSignatures(noColor)
}
