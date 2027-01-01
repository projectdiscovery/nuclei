package network

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"go.uber.org/multierr"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/unresolvedvars"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network/networkclientpool"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/requesterr"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/utils/errkit"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/projectdiscovery/utils/reader"
	syncutil "github.com/projectdiscovery/utils/sync"
)

var _ protocols.Request = &Request{}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.NetworkProtocol
}

// getOpenPorts returns all open ports from list of ports provided in template
// if only 1 port is provided, no need to check if port is open or not
func (request *Request) getOpenPorts(target *contextargs.Context) ([]string, error) {
	if len(request.ports) == 1 {
		// no need to check if port is open or not
		return request.ports, nil
	}
	errs := []error{}
	// if more than 1 port is provided, check if port is open or not
	openPorts := make([]string, 0)
	for _, port := range request.ports {
		cloned := target.Clone()
		if err := cloned.UseNetworkPort(port, request.ExcludePorts); err != nil {
			errs = append(errs, err)
			continue
		}
		addr, err := getAddress(cloned.MetaInput.Input)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		// The preflight dials every candidate port before executeAddress runs,
		// so an address without a port is refused here as well.
		if err := protocolstate.ValidateDialAddress(addr); err != nil {
			errs = append(errs, err)
			continue
		}
		if request.dialer == nil {
			request.dialer, _ = networkclientpool.Get(request.options.Options, &networkclientpool.Configuration{})
		}

		if err := request.options.HostBackoffWait(target.Context(), addr); err != nil {
			return nil, err
		}
		dialCtx, err := request.options.CheckDialAddress(target.Context(), addr)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		conn, err := request.dialer.Dial(dialCtx, "tcp", addr)
		request.options.HostBackoffObserveDial(addr, err)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		_ = conn.Close()
		openPorts = append(openPorts, port)
	}
	if len(openPorts) == 0 {
		return nil, multierr.Combine(errs...)
	}
	return openPorts, nil
}

// countUnsent counts n requests an execution never started as processed, with
// no error (#7838). Each request counts once, at the deepest level it reaches:
// executeRequestWithPayloads counts each request it is given, and each loop
// counts here the ones it doesn't start.
func (request *Request) countUnsent(n int) {
	if n > 0 {
		request.options.Progress.SetRequests(uint64(n))
	}
}

// dialKey identifies a dial in the set of visited addresses. A plain and a
// tls:// entry for one address are different requests, so the key holds the TLS
// flag too (#8263).
func dialKey(address string, useTLS bool) string {
	if useTLS {
		return "tls://" + address
	}

	return address
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(target *contextargs.Context, metadata, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	visitedAddresses := make(mapsutil.Map[string, struct{}])

	if request.Port == "" {
		// backwords compatibility or for other use cases
		// where port is not provided in template
		if err := request.executeOnTarget(target, visitedAddresses, metadata, previous, callback); err != nil {
			return err
		}
	}

	// The total counts every listed port, so a port the loop doesn't start counts
	// as processed: one the port check finds closed, or one the loop doesn't reach.
	started := 0
	defer func() {
		request.countUnsent(utils.SaturatingMulInt(utils.SaturatingMulInt(len(request.ports)-started, len(request.addresses)), request.requestsPerAddress()))
	}()

	// get open ports from list of ports provided in template
	ports, err := request.getOpenPorts(target)
	if len(ports) == 0 {
		return err
	}
	if err != nil {
		// TODO: replace this after scan context is implemented
		gologger.Verbose().Msgf("[%v] got errors while checking open ports: %s\n", request.options.TemplateID, err)
	}

	// stop at first match if requested
	atomicBool := &atomic.Bool{}
	shouldStopAtFirstMatch := request.StopAtFirstMatch || request.options.StopAtFirstMatch || request.options.Options.StopAtFirstMatch
	wrappedCallback := func(event *output.InternalWrappedEvent) {
		if event != nil && event.HasOperatorResult() {
			atomicBool.Store(true)
		}
		callback(event)
	}

	var (
		skipped  bool
		failures error
	)

	for _, port := range ports {
		// A cancel ends the scan. It is not a failure of this port, and every port
		// after it would report the same one.
		ctxErr := target.Context().Err()
		if ctxErr != nil {
			return errors.Wrap(ctxErr, "network scan canceled")
		}

		input := target.Clone()
		// use network port updates input with new port requested in template file
		// and it is ignored if input port is not standard http(s) ports like 80,8080,8081 etc
		// idea is to reduce redundant dials to http ports
		if err := input.UseNetworkPort(port, request.ExcludePorts); err != nil {
			gologger.Debug().Msgf("Could not network port from constants: %s\n", err)
		}

		started++
		targetErr := request.executeOnTarget(input, visitedAddresses, metadata, previous, wrappedCallback)
		if stderrors.Is(targetErr, hosterrorscache.ErrUnresponsiveHost) {
			skipped = true
		} else if targetErr != nil {
			// Each port is its own service, so a failure on one doesn't stop the
			// others, as in the javascript protocol. errkit joins them, as
			// getErrorCause reads the cause of an errkit error only.
			if failures == nil {
				failures = targetErr
			} else {
				failures = errkit.Append(failures, targetErr)
			}
		}
		if shouldStopAtFirstMatch && atomicBool.Load() {
			break
		}
	}

	// A failed port takes precedence over a skipped one, as an address does. The
	// skip is never joined into the failures, so errors.Is(err,
	// ErrUnresponsiveHost) still means that no port failed.
	if failures != nil {
		//nolint:wrapcheck // the failures are returned as they came, joined or not, so a caller sees the errors of its ports
		return failures
	}

	if skipped {
		return hosterrorscache.ErrUnresponsiveHost
	}

	return nil
}

func (request *Request) executeOnTarget(input *contextargs.Context, visited mapsutil.Map[string, struct{}], metadata, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	// An address the loop doesn't start counts as processed, whether it breaks,
	// skips a visited address or returns on a cancel or an error.
	started := 0
	defer func() {
		request.countUnsent(utils.SaturatingMulInt(len(request.addresses)-started, request.requestsPerAddress()))
	}()

	var address string
	var err error

	if request.SelfContained {
		address = ""
	} else {
		address, err = getAddress(input.MetaInput.Input)
	}

	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		// The deferred count counts the requests this input would have sent.
		request.options.Progress.IncrementErrorsBy(1)
		return errors.Wrap(err, "could not get address from url")
	}

	variables := protocolutils.GenerateVariables(address, false, nil)
	scope := request.options.NewVariablesScope(variables)

	request.options.AddTemplateCtxToVariablesScope(input.MetaInput, scope)
	if request.options.Flow != "" {
		scope.AddData(metadata)
		request.options.AddTemplateVariablesToVariablesScope(input.MetaInput, scope)
	}
	scope.AddData(request.options.Constants)

	evaluation := request.options.Variables.EvaluateWithInteractshScope(scope, request.options.Interactsh)
	variablesMap, interactshURLs := evaluation.Values, evaluation.InteractURLs

	// add template ctx variables to varMap
	if request.options.HasTemplateCtx(input.MetaInput) {
		variables = generators.MergeMaps(variables, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	if request.options.Flow != "" {
		variables = generators.MergeMaps(variables, metadata, variablesMap)
	}

	variables = generators.MergeMaps(variablesMap, variables, request.options.Constants)

	// stop at first match if requested
	atomicBool := &atomic.Bool{}
	shouldStopAtFirstMatch := request.StopAtFirstMatch || request.options.StopAtFirstMatch || request.options.Options.StopAtFirstMatch
	wrappedCallback := func(event *output.InternalWrappedEvent) {
		if event != nil && event.HasOperatorResult() {
			atomicBool.Store(true)
		}
		callback(event)
	}

	var (
		skipped bool
		failErr error
	)

	for _, kv := range request.addresses {
		select {
		case <-input.Context().Done():
			return input.Context().Err()
		default:
		}

		actualAddress := replacer.Replace(kv.address, variables)

		key := dialKey(actualAddress, kv.tls)
		if visited.Has(key) && !request.options.Options.DisableClustering {
			continue
		}

		visited.Set(key, struct{}{})

		started++
		addressErr := request.executeAddress(variables, actualAddress, address, input, kv.tls, previous,
			interactshURLs, wrappedCallback)

		switch {
		case stderrors.Is(addressErr, hosterrorscache.ErrUnresponsiveHost):
			// A failed address takes precedence over the skip, which is
			// reported below only when no address failed.
			skipped = true
		case addressErr != nil:
			err = addressErr
			failErr = addressErr
			outputEvent := request.responseToDSLMap("", "", "", address, "")
			gologger.Warning().Msgf("[%v] Could not make network request for (%s) : %s\n", request.options.TemplateID, actualAddress, err)

			callback(&output.InternalWrappedEvent{InternalEvent: outputEvent})
		default:
			err = nil
		}

		if shouldStopAtFirstMatch && atomicBool.Load() {
			break
		}
	}

	if skipped {
		if failErr != nil {
			return failErr
		}

		return hosterrorscache.ErrUnresponsiveHost
	}

	return err
}

// executeAddress executes the request for an address
func (request *Request) executeAddress(variables map[string]interface{}, actualAddress, address string, input *contextargs.Context, shouldUseTLS bool, previous output.InternalEvent, interactshURLs []string, callback protocols.OutputEventCallback) error {
	// A request the loop below doesn't start counts as processed: a payload it
	// skips, one that fails to render, and the rest after a cancel or a skip.
	started := 0
	defer func() {
		request.countUnsent(request.requestsPerAddress() - started)
	}()

	variables = generators.MergeMaps(variables, map[string]interface{}{"Hostname": address})
	payloads := generators.BuildPayloadFromOptions(request.options.Options)

	if !strings.Contains(actualAddress, ":") {
		err := errors.New("no port provided in network protocol request")
		request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
		// The deferred count counts the requests this address would have sent.
		request.options.Progress.IncrementErrorsBy(1)
		return err
	}
	// An address that ends in a colon names no port, and Go reads the empty
	// port as port 0, so it is refused here rather than dialed.
	if err := protocolstate.ValidateDialAddress(actualAddress); err != nil {
		request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
		request.options.Progress.IncrementErrorsBy(1)
		return err
	}
	updatedTarget := input.Clone()
	updatedTarget.MetaInput.Input = actualAddress

	// if request threads matches global payload concurrency we follow it
	shouldFollowGlobal := request.Threads == request.options.Options.PayloadConcurrency

	if request.generator != nil {
		iterator := request.generator.NewIterator()
		var multiErr error
		m := &sync.Mutex{}
		skipped := &atomic.Bool{}
		swg, err := syncutil.New(syncutil.WithSize(request.Threads))
		if err != nil {
			return err
		}

	payloadLoop:
		for {
			value, ok := iterator.Value()
			if !ok {
				break
			}

			select {
			case <-input.Context().Done():
				break payloadLoop
			default:
			}

			// resize check point - nop if there are no changes
			if shouldFollowGlobal && swg.Size != request.options.Options.PayloadConcurrency {
				if err := swg.Resize(input.Context(), request.options.Options.PayloadConcurrency); err != nil {
					m.Lock()
					multiErr = multierr.Append(multiErr, err)
					m.Unlock()
				}
			}
			if request.isUnresponsiveAddress(updatedTarget) {
				// The remaining payloads would be skipped as well, and the
				// deferred count counts them. Wait for the running ones, as an
				// error of theirs takes precedence.
				skipped.Store(true)

				break payloadLoop
			}

			renderedValue, err := render.RenderMap(render.MapInput{
				EvalContext:  request.options.EvalContext(),
				Source:       value,
				Data:         payloads,
				Values:       generators.MergeMaps(variables, value, payloads),
				Interactsh:   request.options.Interactsh,
				InteractURLs: interactshURLs,
			})
			if err != nil {
				request.options.Progress.IncrementErrorsBy(1)
				m.Lock()
				multiErr = multierr.Append(multiErr, errors.Wrap(err, "could not evaluate payload helper expressions"))
				m.Unlock()
				continue
			}

			if err := swg.AddWithContext(input.Context()); err != nil {
				break payloadLoop
			}

			started++
			go func(vars map[string]interface{}, urls []string) {
				defer swg.Done()

				err := request.executeRequestWithPayloads(variables, actualAddress, address, input, shouldUseTLS, vars,
					previous, urls, callback)
				if stderrors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
					skipped.Store(true)
				} else if err != nil {
					m.Lock()
					multiErr = multierr.Append(multiErr, err)
					m.Unlock()
				}
			}(renderedValue.Values, renderedValue.InteractURLs)
		}

		swg.Wait()
		if err := input.Context().Err(); err != nil {
			return err
		}

		if multiErr != nil {
			return multiErr
		}

		if skipped.Load() {
			return hosterrorscache.ErrUnresponsiveHost
		}
	} else {
		value := maps.Clone(payloads)
		started++
		if err := request.executeRequestWithPayloads(variables, actualAddress, address, input, shouldUseTLS, value, previous, interactshURLs, callback); err != nil {
			return err
		}
	}

	return nil
}

func (request *Request) executeRequestWithPayloads(variables map[string]interface{}, actualAddress, address string, input *contextargs.Context, shouldUseTLS bool, payloads map[string]interface{}, previous output.InternalEvent, interactshURLs []string, callback protocols.OutputEventCallback) error {
	var (
		hostname string
		conn     net.Conn
		err      error
	)
	if host, _, err := net.SplitHostPort(actualAddress); err == nil {
		hostname = host
	}
	updatedTarget := input.Clone()
	updatedTarget.MetaInput.Input = actualAddress

	if request.isUnresponsiveAddress(updatedTarget) {
		// A skip is a processed request, not an error.
		request.options.Progress.IncrementRequests()

		return hosterrorscache.ErrUnresponsiveHost
	}

	if err := request.options.HostBackoffWait(input.Context(), actualAddress); err != nil {
		request.options.Progress.IncrementFailedRequestsBy(1)
		return err
	}
	if err := request.options.RateLimitTakeContext(input.Context(), actualAddress); err != nil {
		request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, "could not take rate limit")
	}

	// One stream slot per connection, held until the connection closes. Only
	// a failed dial counts as strain: a banner read that times out on a port
	// running another service is expected, not overload.
	ticket, admitErr := request.options.StreamLimit.Acquire(input.Context(), actualAddress)
	if admitErr != nil {
		return errors.Wrap(admitErr, "could not admit request")
	}
	var dialErr error
	// dialed reports that the dial below actually ran: a request skipped before
	// it never reached the endpoint, so it says nothing about the endpoint.
	var dialed bool
	defer func() {
		ticket.Release(hostlimit.Outcome{Overload: hostlimit.IsOverload(dialErr), Refused: hostlimit.IsRefused(dialErr), Answered: dialed && dialErr == nil})
	}()
	if request.isUnresponsiveAddress(updatedTarget) {
		// A skip is a processed request, not an error.
		request.options.Progress.IncrementRequests()

		return hosterrorscache.ErrUnresponsiveHost
	}

	dialCtx, policyErr := request.options.CheckDialAddress(input.Context(), actualAddress)
	if policyErr != nil {
		dialErr = policyErr
		request.markHostError(updatedTarget, policyErr)
		request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), policyErr)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(policyErr, "could not connect to server")
	}
	dialed = true
	if shouldUseTLS {
		conn, err = request.dialer.DialTLS(dialCtx, "tcp", actualAddress)
	} else {
		conn, err = request.dialer.Dial(dialCtx, "tcp", actualAddress)
	}
	dialErr = err
	// DialTLS fails the handshake after TCP has connected. Backoff follows the
	// TCP result; the request still returns the handshake error.
	request.options.HostBackoffObserveDial(actualAddress, tcpDialError(err))
	// adds it to unresponsive address list if applicable
	request.markHostError(updatedTarget, err)
	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		request.emitErrorEvent(callback, err, address, actualAddress, payloads, previous, hostname, interactshURLs)
		return errors.Wrap(err, "could not connect to server")
	}
	defer func() {
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(request.options.Options.Timeout) * time.Second))

	interactshURLs = append([]string(nil), interactshURLs...)

	var responseBuilder, reqBuilder strings.Builder

	interimValues := generators.MergeMaps(variables, payloads)

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("Network Protocol request variables: %s\n", vardump.DumpVariables(interimValues))
	}

	inputEvents := make(map[string]interface{})
	var stepDurations []time.Duration

	scanContext := input.Context()
	var (
		cancelErr    error
		inFlightRead bool
		// cutStep is the step whose read the cancel ended before its first byte.
		// The answer the final read collects still belongs to it, so the step's
		// name and extractors are applied to those bytes.
		cutStep = -1
	)
	for step, input := range request.Inputs {
		// A cancelled scan stops between the steps of the request. The step in
		// flight is allowed to finish, because it has already been sent, but
		// the steps after it are not started: each of them would wait out the
		// read timeout of a scan that is already over.
		//
		// A conversation the cancellation cut short is not answered, so nothing
		// is matched from it: a step never went out, or the reply stopped
		// wherever the cancel landed. The request reports the cancellation
		// instead, and a payload that carried an out-of-band url is still
		// registered, because the target can call back for it.
		if err := scanContext.Err(); err != nil {
			if step == 0 {
				// nothing was sent: a skipped request is a processed request, not a failure.
				request.options.Progress.IncrementRequests()
				return err
			}
			cancelErr = err
			inFlightRead = request.Inputs[step-1].Read > 0
			break
		}
		result, err := render.Render(render.Input{
			EvalContext:  request.options.EvalContext(),
			Text:         input.Data,
			Values:       interimValues,
			Interactsh:   request.options.Interactsh,
			InteractURLs: interactshURLs,
		})
		if err != nil {
			request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
			request.options.Progress.IncrementFailedRequestsBy(1)

			return errors.Wrap(err, "could not evaluate template expressions")
		}

		data := result.Text
		dataInBytes := []byte(data)
		interactshURLs = result.InteractURLs

		if err := expressions.ContainsUnresolvedVariables(data); err != nil {
			unresolvedvars.Skip(request.options.Progress, request.options.Options, request.options.TemplateID, actualAddress, err)
			// Unresolved variables are a skip, not an error, as in http.
			request.options.Progress.IncrementRequests()
			return nil
		}

		if input.Type.GetType() == hexType {
			dataInBytes, err = hex.DecodeString(data)
			if err != nil {
				request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
				request.options.Progress.IncrementFailedRequestsBy(1)
				return errors.Wrap(err, "could not write request to server")
			}
		}

		reqBuilder.Write(dataInBytes)
		timeStart := time.Now()
		if _, err := conn.Write(dataInBytes); err != nil {
			request.options.Output.Request(request.options.TemplatePath, address, request.Type().String(), err)
			request.options.Progress.IncrementFailedRequestsBy(1)
			request.emitErrorEvent(callback, err, address, actualAddress, payloads, previous, hostname, interactshURLs)
			return errors.Wrap(err, "could not write request to server")
		}

		if input.Read > 0 {
			buffer, err := readExactly(scanContext, conn, int64(input.Read), request.options.Options.GetTimeouts().TcpReadTimeout)
			if err != nil {
				// A read that ends on a cancelled scan is the cancellation, not a
				// failed request of a scan that is already over. The bytes it got
				// are this step's reply, named and extracted as a completed read
				// names them, and the request still reports the result it has.
				if ctxErr := scanContext.Err(); ctxErr != nil {
					if len(buffer) > 0 {
						responseBuilder.Write(buffer)
						bufferStr := string(buffer)
						if input.Name != "" {
							inputEvents[input.Name] = bufferStr
							interimValues[input.Name] = bufferStr
						}
						if request.CompiledOperators != nil {
							values := request.CompiledOperators.ExecuteInternalExtractors(map[string]interface{}{input.Name: bufferStr}, request.Extract)
							maps.Copy(payloads, values)
						}
					}
					// the cut step still took its time, as a completed one records it
					stepDurations = append(stepDurations, time.Since(timeStart))
					cancelErr = ctxErr
					// a cut read that got nothing leaves the answer to the final
					// read, which is the one that can still collect it. A read that
					// got every byte it asked for is not the answer either: the
					// final read is what collects what arrived after it, and
					// skipping it left the data part empty for the matchers
					inFlightRead = len(buffer) > 0 && int64(len(buffer)) < int64(input.Read)
					if len(buffer) == 0 {
						cutStep = step
					}
					break
				}
				request.options.Progress.IncrementFailedRequestsBy(1)
				request.emitErrorEvent(callback, err, address, actualAddress, payloads, previous, hostname, interactshURLs)
				return errkit.Wrap(err, "could not read response from connection")
			}
			stepDurations = append(stepDurations, time.Since(timeStart))

			responseBuilder.Write(buffer)

			bufferStr := string(buffer)
			if input.Name != "" {
				inputEvents[input.Name] = bufferStr
				interimValues[input.Name] = bufferStr
			}

			// Run any internal extractors for the request here and add found values to map.
			if request.CompiledOperators != nil {
				values := request.CompiledOperators.ExecuteInternalExtractors(map[string]interface{}{input.Name: bufferStr}, request.Extract)
				maps.Copy(payloads, values)
			}
		} else {
			stepDurations = append(stepDurations, time.Since(timeStart))
		}
	}

	request.options.Progress.IncrementRequests()

	if request.options.Options.Debug || request.options.Options.DebugRequests || request.options.Options.StoreResponse {
		requestBytes := []byte(reqBuilder.String())
		msg := fmt.Sprintf("[%s] Dumped Network request for %s\n%s", request.options.TemplateID, actualAddress, hex.Dump(requestBytes))
		if request.options.Options.Debug || request.options.Options.DebugRequests {
			gologger.Info().Str("address", actualAddress).Msg(msg)
		}
		if request.options.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(address, request.options.TemplateID, request.Type().String(), msg)
		}
		if request.options.Options.VerboseVerbose {
			gologger.Print().Msgf("\nCompact HEX view:\n%s", hex.EncodeToString(requestBytes))
		}
	}

	request.options.Output.Request(request.options.TemplatePath, actualAddress, request.Type().String(), err)
	gologger.Verbose().Msgf("Sent TCP request to %s", actualAddress)

	bufferSize := 1024
	if request.ReadSize != 0 {
		bufferSize = request.ReadSize
	}
	if request.ReadAll {
		bufferSize = -1
	}

	// A step in flight that read its own answer has nothing left for the final
	// read once the scan is cancelled; one that reads nothing gets its answer
	// here.
	var final []byte
	if cancelErr == nil || !inFlightRead {
		finalTimeout := request.options.Options.GetTimeouts().TcpReadTimeout
		if cancelErr != nil {
			// The scan is over and this read exists only to collect an answer that
			// may already be in flight, so it gets the short idle window rather
			// than the step's whole timeout.
			finalTimeout = readSegmentIdleTimeout
		}
		var readErr error
		final, readErr = ConnReadNWithTimeout(conn, int64(bufferSize), finalTimeout)
		if readErr != nil {
			// The final read is optional (#4737), so its end is not an error. It
			// writes no trace entry: that would put an error in -elog and in the
			// -hps error table for a request that may have matched.
			gologger.Verbose().Msgf("could not read more data from %s: %s", actualAddress, readErr)
		}
	}
	responseBuilder.Write(final)

	// The answer the final read collected belongs to the step the cancel cut
	// before its first byte, so it reaches that step's name and extractors and
	// the dumps below. The request is not matched either way: the conversation
	// was cut short, and its bytes answer a question the target was never asked.
	if cancelErr != nil && cutStep >= 0 {
		cut := request.Inputs[cutStep]
		reply := final
		if cut.Read > 0 && cut.Read < len(reply) {
			reply = reply[:cut.Read]
		}
		if len(reply) > 0 {
			replyStr := string(reply)
			if cut.Name != "" {
				inputEvents[cut.Name] = replyStr
				interimValues[cut.Name] = replyStr
			}
			if request.CompiledOperators != nil {
				values := request.CompiledOperators.ExecuteInternalExtractors(map[string]interface{}{cut.Name: replyStr}, request.Extract)
				maps.Copy(payloads, values)
			}
		}
		// the bytes that belong to the cut step are that step's answer, not the
		// data that arrives after it, so they do not stay in the data part
		final = final[len(reply):]
	}
	// A conversation the cancellation cut short is not answered: a step never went
	// out, or a reply stopped before its read was satisfied, so the operators would
	// answer a question the target was never asked. A negative matcher on the
	// content that never arrived reports a finding for a host that said nothing, so
	// the cancellation is reported instead of an event, as it was before the step
	// read was cut short.
	if cancelErr != nil {
		// a payload that carried an out-of-band url has already been sent, and the
		// target can still call back. The request is registered so the interaction
		// finds it, with an event that carries no response: the conversation never
		// finished, so nothing is matched against it here.
		if request.options.Interactsh != nil && len(interactshURLs) > 0 {
			unfinished := request.responseToDSLMap(reqBuilder.String(), "", "", input.MetaInput.Input, actualAddress)
			delete(unfinished, "data")
			delete(unfinished, "raw")
			if input.MetaInput.CustomIP != "" {
				unfinished["ip"] = input.MetaInput.CustomIP
			} else {
				unfinished["ip"] = request.dialer.GetDialedIP(hostname)
			}
			if request.options.StopAtFirstMatch {
				unfinished["stop-at-first-match"] = true
			}
			maps.Copy(unfinished, previous)
			maps.Copy(unfinished, interimValues)
			maps.Copy(unfinished, inputEvents)
			request.options.Interactsh.MakePlaceholders(interactshURLs, unfinished)
			event := &output.InternalWrappedEvent{InternalEvent: unfinished, UsesInteractsh: true}
			request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
				MakeResultFunc: request.MakeResultEvent,
				Event:          event,
				Operators:      request.CompiledOperators,
				MatchFunc:      request.Match,
				ExtractFunc:    request.Extract,
			})
		}
		return cancelErr
	}

	response := responseBuilder.String()
	outputEvent := request.responseToDSLMap(reqBuilder.String(), string(final), response, input.MetaInput.Input, actualAddress)
	addDurationFields(outputEvent, stepDurations)
	// add response fields to template context and merge templatectx variables to output event
	request.options.AddTemplateVars(input.MetaInput, request.Type(), request.ID, outputEvent)
	if request.options.HasTemplateCtx(input.MetaInput) {
		outputEvent = generators.MergeMaps(outputEvent, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	if input.MetaInput.CustomIP != "" {
		outputEvent["ip"] = input.MetaInput.CustomIP
	} else {
		outputEvent["ip"] = protocols.DialedIPOrRemoteAddr(request.dialer, hostname, conn, len(request.options.Options.Proxy) > 0)
	}
	if request.options.StopAtFirstMatch {
		outputEvent["stop-at-first-match"] = true
	}
	maps.Copy(outputEvent, previous)
	maps.Copy(outputEvent, interimValues)
	maps.Copy(outputEvent, inputEvents)
	if request.options.Interactsh != nil {
		request.options.Interactsh.MakePlaceholders(interactshURLs, outputEvent)
	}

	var event *output.InternalWrappedEvent
	if len(interactshURLs) == 0 {
		event = eventcreator.CreateEventWithAdditionalOptions(request, generators.MergeMaps(payloads, outputEvent), request.options.Options.Debug || request.options.Options.DebugResponse, func(wrappedEvent *output.InternalWrappedEvent) {
			wrappedEvent.OperatorsResult.PayloadValues = payloads
		})
		callback(event)
	} else if request.options.Interactsh != nil {
		event = &output.InternalWrappedEvent{InternalEvent: outputEvent}
		request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
			MakeResultFunc: request.MakeResultEvent,
			Event:          event,
			Operators:      request.CompiledOperators,
			MatchFunc:      request.Match,
			ExtractFunc:    request.Extract,
		})
	}
	if len(interactshURLs) > 0 {
		event.UsesInteractsh = true
	}

	dumpResponse(event, request, response, actualAddress, address)

	return cancelErr
}

func addDurationFields(event output.InternalEvent, durations []time.Duration) {
	for i, duration := range durations {
		seconds := duration.Seconds()
		event[fmt.Sprintf("duration_%d", i+1)] = seconds
		event["duration"] = seconds
	}
}

func dumpResponse(event *output.InternalWrappedEvent, request *Request, response string, actualAddress, address string) {
	cliOptions := request.options.Options
	if cliOptions.Debug || cliOptions.DebugResponse || cliOptions.StoreResponse {
		requestBytes := []byte(response)
		highlightedResponse := responsehighlighter.Highlight(event.OperatorsResult, hex.Dump(requestBytes), cliOptions.NoColor, true)
		msg := fmt.Sprintf("[%s] Dumped Network response for %s\n\n", request.options.TemplateID, actualAddress)
		if cliOptions.Debug || cliOptions.DebugResponse {
			gologger.Debug().Msg(fmt.Sprintf("%s%s", msg, highlightedResponse))
		}
		if cliOptions.StoreResponse {
			request.options.Output.WriteStoreDebugData(address, request.options.TemplateID, request.Type().String(), fmt.Sprintf("%s%s", msg, hex.Dump(requestBytes)))
		}
		if cliOptions.VerboseVerbose {
			displayCompactHexView(event, response, cliOptions.NoColor)
		}
	}
}

func displayCompactHexView(event *output.InternalWrappedEvent, response string, noColor bool) {
	operatorsResult := event.OperatorsResult
	if operatorsResult != nil {
		var allMatches []string
		for _, namedMatch := range operatorsResult.Matches {
			for _, matchElement := range namedMatch {
				allMatches = append(allMatches, hex.EncodeToString([]byte(matchElement)))
			}
		}
		tempOperatorResult := &operators.Result{Matches: map[string][]string{"matchesInHex": allMatches}}
		gologger.Print().Msgf("\nCompact HEX view:\n%s", responsehighlighter.Highlight(tempOperatorResult, hex.EncodeToString([]byte(response)), noColor, false))
	}
}

// tcpDialError reports a failure to open TCP. A TLS handshake error means the
// port already accepted the connection.
func tcpDialError(err error) error {
	if err == nil {
		return nil
	}
	var record tls.RecordHeaderError
	if stderrors.As(err, &record) {
		return nil
	}
	message := err.Error()
	if strings.Contains(message, "tls:") || strings.Contains(message, "tls handshake") {
		return nil
	}
	return err
}

// getAddress returns the address of the host to make request to
func getAddress(toTest string) (string, error) {
	if strings.Contains(toTest, "://") {
		parsed, err := url.Parse(toTest)
		if err != nil {
			return "", err
		}
		toTest = parsed.Host

		if parsed.Port() == "" {
			// With no template port, an http(s) URL reaches here without one,
			// since Transform leaves the port to UseNetworkPort. Use the
			// scheme's default port, so a template that builds {{Host}}:{{Port}}
			// never sends to port 0.
			switch parsed.Scheme {
			case "https":
				toTest = net.JoinHostPort(parsed.Hostname(), "443")
			case "http":
				toTest = net.JoinHostPort(parsed.Hostname(), "80")
			}
		}
	}
	return toTest, nil
}

// readSegmentIdleTimeout is how long a step waits for a further segment once the
// prompt has started to arrive. A reply shorter than the read is an upper bound
// reached, so the wait for more of it is short rather than the step's timeout.
const readSegmentIdleTimeout = 250 * time.Millisecond

// readExactly reads n bytes of a step's prompt, waiting for the segments it
// arrives in. A step that asks for n bytes means n bytes: one Read returns only
// what one segment carried, so a server that writes its prompt in two pieces
// would otherwise leave the next step matching against the first half.
func readExactly(ctx context.Context, conn net.Conn, n int64, timeout time.Duration) ([]byte, error) {
	// Compile rejects a larger read; this guards direct callers.
	if n > maxReadSize {
		return nil, fmt.Errorf("invalid read %d: maximum is %d bytes", n, maxReadSize)
	}

	buffer := make([]byte, 0, n)
	// The step's deadline is absolute: a later idle window may shorten a wait
	// but must never push the step past the timeout the template set.
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	defer func() {
		_ = conn.SetDeadline(time.Time{})
	}()

	// A cancel ends the read now, not at the deadline above: the scan it belongs
	// to is over, and waiting the timeout out would hold the whole scan open. The
	// watcher is joined before the deadline is cleared, so one that took the
	// cancel branch cannot leave a past deadline on a connection that goes back
	// to the pool.
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	defer func() {
		close(stopWatch)
		<-watchDone
	}()
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()

	chunk := make([]byte, n)
	for int64(len(buffer)) < n {
		// The first read waits the step's whole timeout, because the peer may still
		// be answering. A later one waits only a short idle window: a reply shorter
		// than the step asked for has already arrived, and holding the step for the
		// full timeout would make every such template wait for nothing.
		if len(buffer) > 0 && timeout > readSegmentIdleTimeout {
			idle := time.Now().Add(readSegmentIdleTimeout)
			if idle.After(deadline) {
				idle = deadline
			}
			_ = conn.SetReadDeadline(idle)
		}

		read, err := conn.Read(chunk[:n-int64(len(buffer))])
		buffer = append(buffer, chunk[:read]...)
		// The read that a cancel cut comes back as a timeout: the bytes it got
		// before the cancel are the step's reply, and the cancel is what ended it.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return buffer, ctxErr
		}
		switch {
		case err == nil:
			if read == 0 {
				return buffer, nil
			}
		case len(buffer) > 0:
			// Any error with the prompt in hand returns the bytes: the peer said
			// what it was going to say, and a reset or an idle window that closes
			// after it ends the step's prompt. A failure with nothing read keeps
			// its error.
			return buffer, nil
		default:
			return nil, err
		}
	}

	return buffer, nil
}

func ConnReadNWithTimeout(conn net.Conn, n int64, timeout time.Duration) ([]byte, error) {
	switch n {
	case -1:
		// if n is -1 then read all available data from connection
		return reader.ConnReadNWithTimeout(conn, -1, timeout)
	case 0:
		n = 4096 // default buffer size
	}
	// Compile rejects a read-size below -1, but this function is exported, so a
	// negative size other than -1 (read all) is refused here instead of letting
	// make panic on it.
	if n < 0 {
		return nil, fmt.Errorf("invalid read size %d", n)
	}
	if n > maxReadSize {
		return nil, fmt.Errorf("invalid read size %d: maximum is %d bytes", n, maxReadSize)
	}
	// A reply arrives in segments, and one Read returns only what one segment
	// carried: a service that writes its banner in two pieces would otherwise be
	// matched against the first half. readExactly already collects a step's
	// prompt that way, with a short idle window after the first segment so a peer
	// that has finished talking does not hold the step for its whole timeout.
	// This helper is exported and carries no context of its own, so there is
	// nothing to cancel it with: the timeout is what bounds the read.
	return readExactly(context.Background(), conn, n, timeout)
}

// emitErrorEvent creates a matcher event for a failed network I/O operation when
// the template has error/timeout matchers.
func (request *Request) emitErrorEvent(callback protocols.OutputEventCallback, err error, address, actualAddress string, payloads map[string]interface{}, previous output.InternalEvent, hostname string, interactshURLs []string) {
	hasErrorMatchers := request.CompiledOperators != nil && request.CompiledOperators.HasErrorMatchers() && !requesterr.Cancelled(err)
	if !hasErrorMatchers && len(interactshURLs) == 0 {
		return
	}
	outputEvent := request.responseToDSLMap("", "", "", address, actualAddress)
	maps.Copy(outputEvent, previous)
	maps.Copy(outputEvent, payloads)
	if hostname != "" {
		outputEvent["ip"] = request.dialer.GetDialedIP(hostname)
	}
	if request.options.Interactsh != nil {
		request.options.Interactsh.MakePlaceholders(interactshURLs, outputEvent)
	}
	requesterr.Annotate(outputEvent, err, 0)

	var event *output.InternalWrappedEvent
	if hasErrorMatchers {
		event = eventcreator.CreateEventWithAdditionalOptions(request, outputEvent, request.options.Options.Debug || request.options.Options.DebugResponse, func(wrappedEvent *output.InternalWrappedEvent) {
			wrappedEvent.OperatorsResult.PayloadValues = payloads
		})
	} else {
		event = &output.InternalWrappedEvent{InternalEvent: outputEvent}
	}
	if len(interactshURLs) > 0 && request.options.Interactsh != nil {
		event.UsesInteractsh = true
		request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
			MakeResultFunc: request.MakeResultEvent,
			Event:          event,
			Operators:      request.CompiledOperators,
			MatchFunc:      request.Match,
			ExtractFunc:    request.Extract,
		})
	}
	if hasErrorMatchers {
		callback(event)
	}
}

// markHostError checks if the error is a unreponsive host error and marks it
func (request *Request) markHostError(input *contextargs.Context, err error) {
	if request.options.HostErrorsCache != nil {
		request.options.HostErrorsCache.MarkFailedOrRemove(request.options.ProtocolType.String(), input, err)
	}
}

// isUnresponsiveAddress checks if the host is marked unresponsive based on
// execution history. Templates with error/timeout matchers bypass this skip.
func (request *Request) isUnresponsiveAddress(input *contextargs.Context) bool {
	if request.CompiledOperators != nil && request.CompiledOperators.HasErrorMatchers() {
		return false
	}
	if request.options.HostErrorsCache != nil {
		return request.options.HostErrorsCache.Check(request.options.ProtocolType.String(), input)
	}
	return false
}
