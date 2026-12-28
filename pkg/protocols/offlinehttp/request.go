package offlinehttp

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/utils/conversion"
	syncutil "github.com/projectdiscovery/utils/sync"
	unitutils "github.com/projectdiscovery/utils/unit"
)

var _ protocols.Request = &Request{}

const maxSize = 5 * unitutils.Mega

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.OfflineHTTPProtocol
}

// RawInputMode is a flag to indicate if the input is raw input
// rather than a file path
var RawInputMode = false

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, metadata, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	// Prefer response bodies carried on multi-format inputs (burp/jsonl/yaml).
	if rr := input.MetaInput.ReqResp; rr != nil && rr.Response != nil && strings.TrimSpace(rr.Response.Raw) != "" {
		err := request.executeRawInput(rr.Response.Raw, rr.URL.String(), input, callback)
		if err == nil {
			request.options.Progress.IncrementRequests()
		}
		return err
	}

	if RawInputMode {
		err := request.executeRawInput(input.MetaInput.Input, "", input, callback)
		if err == nil {
			request.options.Progress.IncrementRequests()
		}
		return err
	}

	// Export inputs attach ReqResp with a URL-shaped MetaInput.Input. Without a
	// response body there is nothing to match offline; do not treat the URL as a filepath.
	if input.MetaInput.ReqResp != nil {
		return nil
	}

	// syncutil.New rejects a size below 1, so a -bs below 1 reads one file at a time.
	bulkSize := max(request.options.Options.BulkSize, 1)

	wg, err := syncutil.New(syncutil.WithSize(bulkSize)) //nolint:varnamelen // wg names the group throughout
	if err != nil {
		return err
	}

	err = request.getInputPaths(input.Context(), input.MetaInput.Input, func(data string) error {
		if err := wg.AddWithContext(input.Context()); err != nil {
			return err
		}

		go func(data string) {
			defer wg.Done()

			file, err := os.Open(data)
			if err != nil {
				gologger.Error().Msgf("Could not open file path %s: %s\n", data, err)
				return
			}
			defer func() {
				_ = file.Close()
			}()

			stat, err := file.Stat()
			if err != nil {
				gologger.Error().Msgf("Could not stat file path %s: %s\n", data, err)
				return
			}
			if stat.Size() >= int64(maxSize) {
				gologger.Verbose().Msgf("Could not process path %s: exceeded max size\n", data)
				return
			}

			buffer, err := io.ReadAll(file)
			if err != nil {
				gologger.Error().Msgf("Could not read file path %s: %s\n", data, err)
				return
			}
			dataStr := conversion.String(buffer)

			if err := request.executeRawInput(dataStr, data, input, callback); err != nil {
				gologger.Error().Msgf("Could not execute raw input %s: %s\n", data, err)
				// The input failed to scan: counted as an error, not as a second
				// request, so a non-match and a scan that never ran are told apart
				// and the request count still matches the total the template
				// declares for its inputs.
				request.options.Progress.IncrementErrorsBy(1)
				return
			}
		}(data)
		return nil
	})
	wg.Wait()
	if err := input.Context().Err(); err != nil {
		return err
	}
	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, "file", err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, "could not send file request")
	}
	request.options.Progress.IncrementRequests()
	return nil
}

func (request *Request) executeRawInput(data, inputString string, input *contextargs.Context, callback protocols.OutputEventCallback) error {
	resp, err := readResponseFromString(data)
	if err != nil {
		return errors.Wrap(err, "could not read raw response")
	}
	// A dump keeps the body the server sent, which may still be compressed.
	// Decode it here so the body, the raw dump and the header part all read the
	// way they do for the same response fetched live.
	decodeSavedBody(resp, int64(request.options.Options.ResponseReadSize))

	dumpSavedResponse(request, data)
	// the saved response can be megabytes, and masking it is linear in its size, so
	// the work waits until verbose logging is actually on
	gologger.Verbose().MsgFunc(func() string {
		return fmt.Sprintf("[%s] Sent OFFLINE-HTTP request to %s", request.options.TemplateID, request.debugRedactor.Redact(data))
	})

	dumpedResponse, err := httputil.DumpResponse(resp, true)
	if err != nil {
		return errors.Wrap(err, "could not dump raw http response")
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return errors.Wrap(err, "could not read raw http response body")
	}
	// a saved request followed by its response carries the url, the path and the
	// host in its request line. a bare response has none of them, so it keeps the
	// input as the path and the input string as the identity.
	reqURL, path, host := inputString, data, ""
	if resp.Request != nil {
		reqURL = getURLFromRequest(resp.Request)
		path = resp.Request.URL.RequestURI()
		host = requestHost(resp.Request)
	}

	outputEvent := request.responseToDSLMap(resp, path, reqURL, data, conversion.String(dumpedResponse), conversion.String(body), utils.HeadersToString(resp.Header), 0, nil)
	// the host comes from the request line, so it has to be part of the map that
	// is exported: a later step of a flow template reads it from the template
	// context, and the export skips keys that are not in the map yet
	if host != "" {
		outputEvent["host"] = host
	}
	// a saved request names its own url, so the template variables a live http
	// request has (Hostname, BaseURL, Path, ...) come from the same builder the
	// http protocol uses, applied to that url. A bare response names nothing,
	// so it gets none, as before. Keys already in the map are never replaced.
	if resp.Request != nil {
		for k, v := range utils.GenerateVariables(reqURL, false, nil) {
			if _, exists := outputEvent[k]; !exists {
				outputEvent[k] = v
			}
		}
	}
	// add response fields to template context and merge templatectx variables to output event
	request.options.AddTemplateVars(input.MetaInput, request.Type(), request.GetID(), outputEvent)
	if request.options.HasTemplateCtx(input.MetaInput) {
		outputEvent = generators.MergeMaps(outputEvent, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	outputEvent["ip"] = ""

	event := eventcreator.CreateEvent(request, outputEvent, request.options.Options.Debug || request.options.Options.DebugResponse)
	callback(event)
	return nil
}

func getURLFromRequest(req *http.Request) string {
	if req.URL.Scheme == "" {
		req.URL.Scheme = "https"
	}
	target := req.URL.RequestURI()
	// an asterisk-form target (OPTIONS * HTTP/1.1) names the server itself, not
	// a path below it, so the url of that request is its origin. Appending the
	// asterisk would build https://example.com*, which is not a url at all.
	if target == "*" {
		target = "/"
	}
	// the query string is part of the url the request asks for
	return fmt.Sprintf("%s://%s%s", req.URL.Scheme, requestHost(req), target)
}

// requestHost returns the host the request line names.
func requestHost(req *http.Request) string {
	if req.Host != "" {
		return req.Host
	}
	return req.URL.Host
}

// UpdateOptions replaces this request's options with a new copy
func (r *Request) UpdateOptions(opts *protocols.ExecutorOptions) {
	if opts != nil {
		r.options = opts.Copy()
	}
}

// dumpSavedResponse prints the saved response a scan is replaying. The copy that
// leaves the process is masked, because a saved response holds whatever the
// server sent, Set-Cookie included; the event keeps the saved bytes.
func dumpSavedResponse(request *Request, saved string) {
	if !request.options.Options.Debug && !request.options.Options.DebugRequests {
		return
	}
	masked := request.debugRedactor.Redact(saved)
	gologger.Info().Msgf("[%s] Dumped offline-http request for %s", request.options.TemplateID, masked)
	gologger.Print().Msgf("%s", masked)
}
