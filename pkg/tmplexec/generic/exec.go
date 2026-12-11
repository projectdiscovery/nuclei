package generic

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// generic engine as name suggests is a generic template
// execution engine and executes all requests one after another
// without any logic in between
type Generic struct {
	requests []protocols.Request
	options  *protocols.ExecutorOptions
	results  *atomic.Bool
}

// NewGenericEngine creates a new generic engine from a list of requests
func NewGenericEngine(requests []protocols.Request, options *protocols.ExecutorOptions, results *atomic.Bool) *Generic {
	if results == nil {
		results = &atomic.Bool{}
	}
	return &Generic{requests: requests, options: options, results: results}
}

// Compile engine specific compilation
func (g *Generic) Compile() error {
	// protocol/ request is already handled by template executer
	return nil
}

// ExecuteWithResults executes the template and returns results
func (g *Generic) ExecuteWithResults(ctx *scan.ScanContext) error {
	dynamicValues := make(map[string]interface{})
	if ctx.Input.HasArgs() {
		ctx.Input.ForEach(func(key string, value interface{}) {
			dynamicValues[key] = value
		})
	}
	previous := mapsutil.NewSyncLockMap[string, any]()

	// matched tracks a match of this execution (one target) only; the
	// executer-wide g.results is shared across targets and stays set after
	// any earlier target matched, so it must not gate the request loop
	matched := &atomic.Bool{}

	for _, req := range g.requests {
		select {
		case <-ctx.Context().Done():
			return ctx.Context().Err()
		default:
		}

		inputItem := ctx.Input.Clone()
		if g.options.InputHelper != nil && ctx.Input.MetaInput.Input != "" && !utils.HasOfflineHTTPResponse(ctx.Input.MetaInput, req.Type()) {
			if inputItem.MetaInput.Input = g.options.InputHelper.TransformPinned(inputItem.MetaInput.Input, inputItem.MetaInput.CustomIP, req.Type()); inputItem.MetaInput.Input == "" {
				return nil
			}
		}

		// the callback is not concurrent safe, and the scan context no longer
		// serializes it for us, so it carries its own lock
		var callbackMu sync.Mutex
		err := req.ExecuteWithResults(inputItem, dynamicValues, output.InternalEvent(previous.GetAll()), func(event *output.InternalWrappedEvent) {
			callbackMu.Lock()
			defer callbackMu.Unlock()
			if event == nil {
				// ideally this should never happen since protocol exits on error and callback is not called
				return
			}

			utils.FillPreviousEvent(req.GetID(), event, previous)

			if event.HasOperatorResult() {
				g.results.CompareAndSwap(false, true)
				// only a real match counts for stop-at-first-match: extractor-only
				// events (the login-flow pattern) must not stop the remaining requests
				if utils.IsOutputMatch(event) {
					matched.CompareAndSwap(false, true)
				}
			}
			// for ExecuteWithResults : this callback will execute user defined callback and some error handling
			// for Execute : this callback will print the result to output
			ctx.LogEvent(event)
		})
		if err != nil {
			utils.LogRequestError(ctx, g.options.TemplateID, err)
		}
		// If a match was found and stop at first match is set, break out of the loop and return
		if matched.Load() && (g.options.StopAtFirstMatch || g.options.Options.StopAtFirstMatch) {
			break
		}
	}
	return nil
}

// Type returns the type of engine
func (g *Generic) Name() string {
	return "generic"
}
