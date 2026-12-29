package templates

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/catchall"
	protocolUtils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	cryptoutil "github.com/projectdiscovery/utils/crypto"
)

// CanCluster reports whether the template itself is eligible for request
// clustering before checking its protocol request. Flow, multiprotocol,
// info-placeholder, variable/constant, self-contained, and signed templates
// run on their own because a cluster executes only its first member's request
// and template-level options.
func (template *Template) CanCluster() bool {
	if template == nil {
		return false
	}
	hasVars := template.Variables.Len() > 0 || (template.Options != nil && template.Options.Variables.Len() > 0)
	hasConstants := len(template.Constants) > 0 || (template.Options != nil && len(template.Options.Constants) > 0)
	return template.Flow == "" &&
		!template.SelfContained &&
		!template.UsesRequestSignature() &&
		(template.Options == nil || !template.Options.IsMultiProtocol) &&
		!template.Info.HasPlaceholders() &&
		!hasVars &&
		!hasConstants
}

// Cluster clusters a list of templates into a lesser number if possible based
// on the similarity between the sent requests.
//
// If the attributes match, multiple requests can be clustered into a single
// request which saves time and network resources during execution.
//
// The clusterer goes through all the templates, looking for templates with a single
// HTTP/DNS/TLS request to an endpoint (multiple requests aren't clustered as of now).
//
// All the templates are iterated and any templates with request that is identical
// to the first individual request is compared for equality.
// The equality check is performed as described below -
//
// Cases where clustering is not performed (request is considered different)
//   - If request contains payloads,raw,body,unsafe,req-condition,name attributes
//   - If an HTTP request sends race copies (race with a race_count above 0, outside a pipeline)
//   - If request methods,max-redirects,disable-cookie,redirects,host-redirects,protocol-redirects are not equal
//   - If request paths aren't identical.
//   - If request headers aren't identical
//   - Similarly for DNS, only identical DNS requests are clustered to a target.
//   - Similarly for TLS, only identical TLS requests are clustered to a target.
//
// If multiple requests are identified as identical, they are appended to a slice.
// Finally, the engine creates a single executer with a clusteredexecuter for all templates
// in a cluster.
func Cluster(list []*Template) [][]*Template {
	http := make(map[uint64][]*Template)
	dns := make(map[uint64][]*Template)
	ssl := make(map[uint64][]*Template)
	// keys in the order they were first seen, so the clusters come out in the
	// same order on every run instead of Go's random map order
	var httpKeys, dnsKeys, sslKeys []uint64

	final := [][]*Template{}

	// Split up templates that might be clusterable
	for _, template := range list {
		if !template.CanCluster() {
			final = append(final, []*Template{template})
			continue
		}

		switch {
		case len(template.RequestsDNS) == 1:
			if template.RequestsDNS[0].IsClusterable() {
				hash := template.RequestsDNS[0].TmplClusterKey()
				if dns[hash] == nil {
					dns[hash] = []*Template{}
					dnsKeys = append(dnsKeys, hash)
				}
				dns[hash] = append(dns[hash], template)
			} else {
				final = append(final, []*Template{template})
			}

		case len(template.RequestsHTTP) == 1:
			if template.RequestsHTTP[0].IsClusterable() {
				hash := template.RequestsHTTP[0].TmplClusterKey()
				if http[hash] == nil {
					http[hash] = []*Template{}
					httpKeys = append(httpKeys, hash)
				}
				http[hash] = append(http[hash], template)
			} else {
				final = append(final, []*Template{template})
			}
		case len(template.RequestsSSL) == 1:
			if template.RequestsSSL[0].IsClusterable() {
				hash := template.RequestsSSL[0].TmplClusterKey()
				if ssl[hash] == nil {
					ssl[hash] = []*Template{}
					sslKeys = append(sslKeys, hash)
				}
				ssl[hash] = append(ssl[hash], template)
			} else {
				final = append(final, []*Template{template})
			}
		default:
			final = append(final, []*Template{template})
		}
	}

	// add all clusterd templates
	for _, hash := range httpKeys {
		final = append(final, http[hash])
	}
	for _, hash := range dnsKeys {
		final = append(final, dns[hash])
	}
	for _, hash := range sslKeys {
		final = append(final, ssl[hash])
	}

	return final
}

// ClusterID transforms clusterization into a mathematical hash repeatable across executions with the same templates
func ClusterID(templates []*Template) string {
	allIDS := make([]string, len(templates))
	for tplIndex, tpl := range templates {
		allIDS[tplIndex] = tpl.ID
	}
	sort.Strings(allIDS)
	ids := strings.Join(allIDS, ",")
	return cryptoutil.SHA256Sum(ids)
}

// ClusterTemplates clusters templates and returns:
// - the final list of templates (with clustered templates merged)
// - the count of templates that were clustered
// - a map of cluster ID to the original template IDs in each cluster
func ClusterTemplates(templatesList []*Template, options *protocols.ExecutorOptions) ([]*Template, int, map[string][]string) {
	if options.Options.OfflineHTTP || options.Options.DisableClustering {
		return templatesList, 0, nil
	}

	var clusterCount int
	clusterMappings := make(map[string][]string)

	finalTemplatesList := make([]*Template, 0, len(templatesList))
	clusters := Cluster(templatesList)
	for _, cluster := range clusters {
		if len(cluster) > 1 {
			// The options are the engine's, shared with every other cluster and
			// with the templates that are not clustered. A cluster names itself
			// on the request it runs, which carries its own options, so the
			// shared ones are passed through untouched.
			clusterID := fmt.Sprintf("cluster-%s", ClusterID(cluster))

			// Collect all template IDs in this cluster
			clusterTemplateIDs := make([]string, len(cluster))
			for i, tpl := range cluster {
				clusterTemplateIDs[i] = tpl.ID
			}
			clusterMappings[clusterID] = clusterTemplateIDs

			for _, req := range cluster[0].RequestsDNS {
				req.Options().TemplateID = clusterID
			}
			for _, req := range cluster[0].RequestsHTTP {
				req.Options().TemplateID = clusterID
			}
			for _, req := range cluster[0].RequestsSSL {
				req.Options().TemplateID = clusterID
			}
			executer := NewClusterExecuter(cluster, options)
			finalTemplatesList = append(finalTemplatesList, &Template{
				ID:            clusterID,
				RequestsDNS:   cluster[0].RequestsDNS,
				RequestsHTTP:  cluster[0].RequestsHTTP,
				RequestsSSL:   cluster[0].RequestsSSL,
				Executer:      executer,
				TotalRequests: executer.Requests(),
			})
			clusterCount += len(cluster)
		} else {
			finalTemplatesList = append(finalTemplatesList, cluster...)
		}
	}
	return finalTemplatesList, clusterCount, clusterMappings
}

// ClusterExecuter executes a group of requests for a protocol for a clustered
// request. It is different from normal executers since the original
// operators are all combined and post processed after making the request.
type ClusterExecuter struct {
	requests     protocols.Request
	operators    []*clusteredOperator
	templateType types.ProtocolType
	options      *protocols.ExecutorOptions
}

type clusteredOperator struct {
	templateID       string
	templatePath     string
	templateVerifier string
	templateEncoded  string
	templateInfo     model.Info
	operator         *operators.Operators
	request          protocols.Request
}

var _ protocols.Executer = &ClusterExecuter{}

// NewClusterExecuter creates a new request executer for list of requests
func NewClusterExecuter(requests []*Template, options *protocols.ExecutorOptions) *ClusterExecuter {
	executer := &ClusterExecuter{options: options}
	if len(requests[0].RequestsDNS) == 1 {
		executer.templateType = types.DNSProtocol
		executer.requests = requests[0].RequestsDNS[0]
	} else if len(requests[0].RequestsHTTP) == 1 {
		executer.templateType = types.HTTPProtocol
		executer.requests = requests[0].RequestsHTTP[0]
	} else if len(requests[0].RequestsSSL) == 1 {
		executer.templateType = types.SSLProtocol
		executer.requests = requests[0].RequestsSSL[0]
	}
	appendOperator := func(req *Template, request protocols.Request, operator *operators.Operators) {
		operator.TemplateID = req.ID
		operator.ExcludeMatchers = options.ExcludeMatchers

		var templateEncoded string
		if req.Options != nil && req.Options.Options != nil {
			templateEncoded = req.Options.EncodeTemplate()
		}

		executer.operators = append(executer.operators, &clusteredOperator{
			operator:         operator,
			templateID:       req.ID,
			templateInfo:     req.Info,
			templatePath:     req.Path,
			templateVerifier: req.TemplateVerifier,
			templateEncoded:  templateEncoded,
			request:          request,
		})
	}
	for _, req := range requests {
		switch executer.templateType {
		case types.DNSProtocol:
			if req.RequestsDNS[0].CompiledOperators != nil {
				appendOperator(req, req.RequestsDNS[0], req.RequestsDNS[0].CompiledOperators)
			}
		case types.HTTPProtocol:
			if req.RequestsHTTP[0].CompiledOperators != nil {
				appendOperator(req, req.RequestsHTTP[0], req.RequestsHTTP[0].CompiledOperators)
			}
		case types.SSLProtocol:
			if req.RequestsSSL[0].CompiledOperators != nil {
				appendOperator(req, req.RequestsSSL[0], req.RequestsSSL[0].CompiledOperators)
			}
		}
	}
	// Clustering runs after each template has already been compiled, and the
	// engine executes this cluster without compiling it again. The shared
	// request has to know about sibling operators before the first scan.
	executer.markClusteredResponse()
	return executer
}

// operatorRequest returns the request whose options root the operator's
// template sandbox, falling back to the cluster request when absent.
func (e *ClusterExecuter) operatorRequest(operator *clusteredOperator) protocols.Request {
	if operator.request != nil {
		return operator.request
	}
	return e.requests
}

// markClusteredResponse builds the full response when any clustered template
// matches on it. Only the first template's operators live on the request.
func (e *ClusterExecuter) markClusteredResponse() {
	httpRequest, ok := e.requests.(*http.Request)
	if !ok {
		return
	}
	for _, operator := range e.operators {
		if operator != nil && operator.operator != nil && operator.operator.NeedsResponse() {
			httpRequest.RequireFullResponse()
			return
		}
	}
}

// Compile compiles the execution generators preparing any requests possible.
func (e *ClusterExecuter) Compile() error {
	if err := e.requests.Compile(e.options); err != nil {
		return err
	}
	// The compiled request is shared by every host worker. Mark it here, before
	// any of those workers run, so the flag is not written during execution.
	e.markClusteredResponse()
	return nil
}

// Requests returns the total number of requests the rule will perform
func (e *ClusterExecuter) Requests() int {
	var count int
	count += e.requests.Requests()
	return count
}

// SelectedBy reports whether selection selects the template. A cluster is
// selected when any of its members is.
func (template *Template) SelectedBy(selection protocols.TemplateSelection) bool {
	if cluster, ok := template.Executer.(*ClusterExecuter); ok {
		return slices.ContainsFunc(cluster.operators, func(operator *clusteredOperator) bool {
			return selection.Allows(operator.templatePath)
		})
	}
	return selection.Allows(template.Path)
}

// TemplateIDs returns the IDs of the members selection selects; a nil
// selection selects every member.
func (e *ClusterExecuter) TemplateIDs(selection protocols.TemplateSelection) []string {
	ids := make([]string, 0, len(e.operators))
	for _, operator := range e.operators {
		if selection == nil || selection.Allows(operator.templatePath) {
			ids = append(ids, operator.templateID)
		}
	}
	return ids
}

// noteInteractshUnavailable records every operator this target ran under its own
// template ID when the error says the scan had no interactsh client, unless the
// user turned interactsh off (-ni): then it is what they asked for.
func (e *ClusterExecuter) noteInteractshUnavailable(err error, operators []*clusteredOperator) {
	if e.options != nil && e.options.Options != nil && e.options.Options.NoInteractsh {
		return
	}
	for _, operator := range operators {
		utils.NoteInteractshUnavailable(operator.templateID, err)
	}
}

// TemplatePaths returns the paths of every member.
func (e *ClusterExecuter) TemplatePaths() []string {
	paths := make([]string, 0, len(e.operators))
	for _, operator := range e.operators {
		paths = append(paths, operator.templatePath)
	}
	return paths
}

// Members calls fn with the path and info of every member.
func (e *ClusterExecuter) Members(fn func(path string, info model.Info)) {
	for _, operator := range e.operators {
		fn(operator.templatePath, operator.templateInfo)
	}
}

// operatorsFor returns the members selected for input by per-target profiles.
func (e *ClusterExecuter) operatorsFor(input *contextargs.MetaInput) []*clusteredOperator {
	if e.options.TargetScope == nil {
		return e.operators
	}
	selection := e.options.TargetScope.For(input)
	if selection == nil {
		return e.operators
	}
	return slices.DeleteFunc(slices.Clone(e.operators), func(operator *clusteredOperator) bool {
		return !selection.Allows(operator.templatePath)
	})
}

// onCatchAllPage reports whether operator matched only because the host serves
// this page for any missing path.
func onCatchAllPage(event *output.InternalWrappedEvent, operator *clusteredOperator, input string) bool {
	if event.CatchAll == nil || !catchall.Applies(operator.templateInfo, operator.operator) || !event.CatchAll() {
		return false
	}
	gologger.Verbose().Msgf("[%s] Dropped match on %s: the host serves this page for any missing path", operator.templateID, input)
	return true
}

// Execute executes the protocol group and returns true or false if results were found.
func (e *ClusterExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	// A request reports its responses on the goroutines that read them, and an
	// out-of-band response is reported by the interactsh poller, so the
	// callback can run on more than one goroutine and after the request
	// returned. The match is recorded behind an atomic for that reason.
	var results atomic.Bool
	// a member's result the sink refused, reported to the caller
	var writeErrMu sync.Mutex
	var clusterWriteErr error

	clusterOperators := e.operatorsFor(ctx.Input.MetaInput)
	if len(clusterOperators) == 0 {
		return false, nil
	}

	inputItem := ctx.Input.Clone()
	if e.options.InputHelper != nil && ctx.Input.MetaInput.Input != "" {
		if inputItem.MetaInput.Input = e.options.InputHelper.TransformPinned(ctx.Input.MetaInput.Input, ctx.Input.MetaInput.CustomIP, e.templateType); ctx.Input.MetaInput.Input == "" {
			return false, nil
		}
	}
	previous := make(map[string]interface{})
	dynamicValues := make(map[string]interface{})

	// Track if callback was invoked
	callbackCalled := &atomic.Bool{}

	err := e.requests.ExecuteWithResults(inputItem, dynamicValues, previous, func(event *output.InternalWrappedEvent) {
		callbackCalled.Store(true)
		if event == nil {
			return
		}
		if event.InternalEvent == nil {
			event.InternalEvent = make(map[string]interface{})
		}
		for _, operator := range clusterOperators {
			clonedEvent := event.CloneShallow()

			request := e.operatorRequest(operator)
			result, matched := operator.operator.Execute(clonedEvent.InternalEvent, request.Match, request.Extract, e.options.Options.Debug || e.options.Options.DebugResponse)
			clonedEvent.InternalEvent["template-id"] = operator.templateID
			clonedEvent.InternalEvent["template-path"] = operator.templatePath
			clonedEvent.InternalEvent["template-info"] = operator.templateInfo
			clonedEvent.InternalEvent["template-verifier"] = operator.templateVerifier

			if matched && result != nil && onCatchAllPage(event, operator, ctx.Input.MetaInput.Input) {
				continue
			}
			if matched && result != nil {
				clonedEvent.OperatorsResult = result
				clonedEvent.Results = e.requests.MakeResultEvent(clonedEvent)
				for _, res := range clonedEvent.Results {
					res.TemplateVerifier = operator.templateVerifier
					res.TemplateEncoded = operator.templateEncoded
				}
				results.Store(true)

				// A caller can install a callback on the context: a workflow
				// step collects the extracts a later step may reference that
				// way. Fire it as a single template's executer does, and keep
				// writing the result here, so the callback observes the result
				// instead of owning it, as in ExecuteWithResults.
				ctx.LogEvent(clonedEvent)
				// A sink that refuses the result is reported to the caller: the
				// target it belongs to has to stay in flight, or a resumed scan
				// skips the finding.
				if _, writeErr := writer.WriteResult(clonedEvent, e.options.Output, e.options.Progress, e.options.IssuesClient); writeErr != nil {
					writeErrMu.Lock()
					if clusterWriteErr == nil {
						clusterWriteErr = writeErr
					}
					writeErrMu.Unlock()
				}
			} else if !matched && e.options.Options.MatcherStatus {
				if err := e.options.Output.WriteFailure(clonedEvent); err != nil {
					gologger.Warning().Msgf("Could not write failure event to output: %s\n", err)
				}
			}
		}
	})

	// A clustered request runs the protocol directly, so it never reaches the
	// runner that records a template which could not run for want of an
	// interaction URL. Each member is recorded under its own template ID: the
	// summary names templates, and the cluster has no ID of its own.
	if err != nil {
		e.noteInteractshUnavailable(err, clusterOperators)
	}

	// Fallback: if callback was never called and matcher-status is enabled,
	// write failure events for each operator in the cluster
	if !callbackCalled.Load() && e.options.Options.MatcherStatus {
		// Parse URL fields from the input
		fields := protocolUtils.GetJsonFieldsFromURL(ctx.Input.MetaInput.Input)
		for _, operator := range clusterOperators {
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			fakeEvent := &output.InternalWrappedEvent{
				Results: []*output.ResultEvent{
					{
						TemplateID:       operator.templateID,
						TemplatePath:     operator.templatePath,
						TemplateVerifier: operator.templateVerifier,
						TemplateEncoded:  operator.templateEncoded,
						Info:             operator.templateInfo,
						Type:             e.templateType.String(),
						Host:             fields.Host,
						Port:             fields.Port,
						Scheme:           fields.Scheme,
						URL:              fields.URL,
						Path:             fields.Path,
						Timestamp:        time.Now(),
						Error:            errMsg,
					},
				},
				OperatorsResult: &operators.Result{
					Matched: false,
				},
			}
			if err := e.options.Output.WriteFailure(fakeEvent); err != nil {
				gologger.Warning().Msgf("Could not write failure event to output: %s\n", err)
			}
		}
	}

	// A skip is reported like the engine's own skip of a target: in the
	// failure event, without a warning.
	if errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
		err = nil
	}

	writeErrMu.Lock()
	defer writeErrMu.Unlock()
	if clusterWriteErr != nil {
		// joined, as TemplateExecuter.Execute does, so a request error next to
		// a refused result does not hide the lost result from the caller
		if err == nil {
			err = clusterWriteErr
		} else {
			err = errors.Join(err, clusterWriteErr)
		}
	}
	return results.Load(), err
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (e *ClusterExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	clusterOperators := e.operatorsFor(ctx.Input.MetaInput)
	if len(clusterOperators) == 0 {
		return nil, nil
	}
	dynamicValues := make(map[string]interface{})

	inputItem := ctx.Input.Clone()
	if e.options.InputHelper != nil && ctx.Input.MetaInput.Input != "" {
		if inputItem.MetaInput.Input = e.options.InputHelper.TransformPinned(ctx.Input.MetaInput.Input, ctx.Input.MetaInput.CustomIP, e.templateType); ctx.Input.MetaInput.Input == "" {
			return nil, nil
		}
	}
	// Events are logged on the caller's context so its OnResult callback fires,
	// exactly as a single template's executer does. A workflow step drives its
	// subtemplates through that callback, so logging to a private context would
	// silently drop every subtemplate of a clustered step.
	err := e.requests.ExecuteWithResults(inputItem, dynamicValues, nil, func(event *output.InternalWrappedEvent) {
		if event == nil {
			// A protocol can report nothing for a response it could not read;
			// Execute ignores such an event too.
			return
		}
		if event.InternalEvent == nil {
			event.InternalEvent = make(map[string]interface{})
		}
		for _, operator := range clusterOperators {
			clonedEvent := event.CloneShallow()

			request := e.operatorRequest(operator)
			result, matched := operator.operator.Execute(clonedEvent.InternalEvent, request.Match, request.Extract, e.options.Options.Debug || e.options.Options.DebugResponse)
			if matched && result != nil && onCatchAllPage(event, operator, ctx.Input.MetaInput.Input) {
				continue
			}
			if matched && result != nil {
				clonedEvent.OperatorsResult = result
				clonedEvent.InternalEvent["template-id"] = operator.templateID
				clonedEvent.InternalEvent["template-path"] = operator.templatePath
				clonedEvent.InternalEvent["template-info"] = operator.templateInfo
				clonedEvent.InternalEvent["template-verifier"] = operator.templateVerifier
				clonedEvent.Results = e.requests.MakeResultEvent(clonedEvent)
				for _, res := range clonedEvent.Results {
					res.TemplateVerifier = operator.templateVerifier
					res.TemplateEncoded = operator.templateEncoded
				}
				ctx.LogEvent(clonedEvent)
			}
		}
	})
	if err != nil {
		ctx.LogError(err)
		// a clustered request runs the protocol directly, so it never reaches the
		// runner that records a template which could not run for want of an
		// interaction URL; each member is recorded under its own template ID
		e.noteInteractshUnavailable(err, clusterOperators)
	}

	// The skip is logged on ctx above, so the caller does not warn about it as
	// it would about a failed request.
	if errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
		err = nil
	}
	return ctx.GenerateResult(), err
}
