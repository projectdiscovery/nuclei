package http

import (
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	convUtil "github.com/projectdiscovery/utils/conversion"
)

// Match matches a generic data response again a given matcher
// TODO: Try to consolidate this in protocols.MakeDefaultMatchFunc to avoid any inconsistencies
func (request *Request) Match(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	item, ok := request.getMatchPart(matcher.Part, data)
	// an llm matcher with inputs compares whole responses instead of one part
	if !ok && matcher.Type.MatcherType != matchers.DSLMatcher && len(matcher.Inputs) == 0 {
		return false, []string{}
	}

	switch matcher.GetType() {
	case matchers.StatusMatcher:
		statusCode, ok := getStatusCode(data)
		if !ok {
			return false, []string{}
		}
		respSnippet := types.ToString(data["response"])
		if respSnippet == "" {
			respSnippet = types.ToString(data["header"])
		}
		return matcher.Result(matcher.MatchStatusCode(statusCode)), []string{responsehighlighter.CreateStatusCodeSnippet(respSnippet, statusCode)}
	case matchers.SizeMatcher:
		return matcher.Result(matcher.MatchSize(len(item))), []string{}
	case matchers.WordsMatcher:
		return matcher.ResultWithMatchedSnippet(matcher.MatchWordsWithOptions(item, data, request.options.EvalContext()))
	case matchers.RegexMatcher:
		return matcher.ResultWithMatchedSnippet(matcher.MatchRegex(item))
	case matchers.BinaryMatcher:
		return matcher.ResultWithMatchedSnippet(matcher.MatchBinary(item))
	case matchers.DSLMatcher:
		return matcher.Result(matcher.MatchDSLWithOptions(data, request.options.EvalContext())), []string{}
	case matchers.XPathMatcher:
		return matcher.Result(matcher.MatchXPath(item)), []string{}
	case matchers.LLMMatcher:
		return protocols.MatchLLM(data, matcher, item, request.options)
	}
	return false, []string{}
}

func getStatusCode(data map[string]interface{}) (int, bool) {
	statusCodeValue, ok := data["status_code"]
	if !ok {
		return 0, false
	}
	statusCode, ok := statusCodeValue.(int)
	if !ok {
		return 0, false
	}
	return statusCode, true
}

// Extract performs extracting operation for an extractor on model and returns true or false.
func (request *Request) Extract(data map[string]interface{}, extractor *extractors.Extractor) map[string]struct{} {
	item, ok := request.getMatchPart(extractor.Part, data)
	if !ok && !extractors.SupportsMap(extractor) {
		return nil
	}
	switch extractor.GetType() {
	case extractors.RegexExtractor:
		return extractor.ExtractRegex(item)
	case extractors.KValExtractor:
		return extractor.ExtractKval(data)
	case extractors.XPathExtractor:
		return extractor.ExtractXPath(item)
	case extractors.JSONExtractor:
		return extractor.ExtractJSON(item)
	case extractors.DSLExtractor:
		return extractor.ExtractDSLWithOptions(data, request.options.EvalContext())
	case extractors.LLMExtractor:
		return protocols.ExtractLLM(data, extractor, item, request.options)
	}
	return nil
}

// getMatchPart returns the match part honoring "all" matchers + others.
func (request *Request) getMatchPart(part string, data output.InternalEvent) (string, bool) {
	if part == "" {
		part = "body"
	}
	if part == "header" {
		part = "all_headers"
	}
	var itemStr string

	if part == "all" {
		builder := &strings.Builder{}
		builder.WriteString(types.ToString(data["body"]))
		builder.WriteString(types.ToString(data["all_headers"]))
		itemStr = builder.String()
	} else {
		item, ok := data[part]
		if !ok {
			return "", false
		}
		itemStr = types.ToString(item)
	}
	return itemStr, true
}

// responseToDSLMap converts an HTTP response to a map for use in DSL matching
func (request *Request) responseToDSLMap(resp *http.Response, host, matched, rawReq, rawResp, body, headers string, duration time.Duration, extra map[string]interface{}) output.InternalEvent {
	data := make(output.InternalEvent, 12+len(extra)+len(resp.Header)+len(resp.Cookies()))
	maps.Copy(data, extra)
	for _, cookie := range resp.Cookies() {
		request.setHashOrDefault(data, strings.ToLower(cookie.Name), cookie.Value)
	}
	for k, v := range resp.Header {
		request.setHashOrDefault(data, dslHeaderName(k), strings.Join(v, " "))
	}
	data["host"] = host
	data["type"] = request.Type().String()
	data["matched"] = matched
	request.setHashOrDefault(data, "request", rawReq)
	request.setHashOrDefault(data, "response", rawResp)
	data["status_code"] = resp.StatusCode
	request.setHashOrDefault(data, "body", body)
	request.setHashOrDefault(data, "all_headers", headers)
	request.setHashOrDefault(data, "header", headers)
	data["duration"] = duration.Seconds()
	data["template-id"] = request.options.TemplateID
	data["template-info"] = request.options.TemplateInfo
	data["template-path"] = request.options.TemplatePath

	data["content_length"] = utils.CalculateContentLength(resp.ContentLength, int64(len(body)))

	if request.StopAtFirstMatch || request.options.StopAtFirstMatch {
		data["stop-at-first-match"] = true
	}

	enrichEventWithTLSMetadata(data, resp)
	return data
}

// TODO: disabling hdd storage while testing backpressure mechanism
func (request *Request) setHashOrDefault(data output.InternalEvent, k string, v string) {
	// if hash, err := request.options.Storage.SetString(v); err == nil {
	// 	data[k] = hash
	// } else {
	data[k] = v
	//}
}

// MakeResultEvent creates a result event from internal wrapped event
func (request *Request) MakeResultEvent(wrapped *output.InternalWrappedEvent) []*output.ResultEvent {
	return protocols.MakeDefaultResultEvent(request, wrapped)
}

func (request *Request) GetCompiledOperators() []*operators.Operators {
	return []*operators.Operators{request.CompiledOperators}
}

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	fields := utils.GetJsonFieldsFromURL(types.ToString(wrapped.InternalEvent["host"]))
	if types.ToString(wrapped.InternalEvent["ip"]) != "" {
		fields.Ip = types.ToString(wrapped.InternalEvent["ip"])
	}
	if types.ToString(wrapped.InternalEvent["path"]) != "" {
		fields.Path = types.ToString(wrapped.InternalEvent["path"])
	}
	var isGlobalMatchers bool
	if value, ok := wrapped.InternalEvent["global-matchers"]; ok {
		isGlobalMatchers = value.(bool)
	}
	var analyzerDetails string
	if value, ok := wrapped.InternalEvent["analyzer_details"]; ok {
		analyzerDetails = value.(string)
	}
	var reqURLPattern string
	if request.options.ExportReqURLPattern {
		if value, ok := wrapped.InternalEvent[ReqURLPatternKey]; ok {
			reqURLPattern = types.ToString(value)
		}
	}
	data := &output.ResultEvent{
		TemplateID:       types.ToString(wrapped.InternalEvent["template-id"]),
		TemplatePath:     types.ToString(wrapped.InternalEvent["template-path"]),
		Info:             wrapped.InternalEvent["template-info"].(model.Info),
		TemplateVerifier: request.options.TemplateVerifier,
		Type:             types.ToString(wrapped.InternalEvent["type"]),
		Host:             fields.Host,
		Port:             fields.Port,
		Scheme:           fields.Scheme,
		URL:              fields.URL,
		Path:             fields.Path,
		Matched:          types.ToString(wrapped.InternalEvent["matched"]),
		Metadata:         wrapped.OperatorsResult.PayloadValues,
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
		Timestamp:        time.Now(),
		MatcherStatus:    true,
		IP:               fields.Ip,
		GlobalMatchers:   isGlobalMatchers,
		Request:          request.savedRequest(types.ToString(wrapped.InternalEvent["request"])),
		Response:         request.truncateResponse(eventResponse(wrapped.InternalEvent)),
		CURLCommand:      types.ToString(wrapped.InternalEvent["curl-command"]),
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
		AnalyzerDetails:  analyzerDetails,
		ReqURLPattern:    reqURLPattern,
	}
	return data
}

// savedRequest caps the request body stored on a result. The event keeps the
// full request so matchers can read past RequestSaveSize.
func (request *Request) savedRequest(dump string) string {
	if request.options == nil || request.options.Options == nil {
		return dump
	}
	return string(capDumpBody(convUtil.Bytes(dump), request.options.Options.RequestSaveSize))
}

// eventResponse returns the full response of event. Events matched after the
// response chain is released, such as interactsh matches, may not carry it, so
// it is rebuilt from the headers and body they keep.
func eventResponse(event output.InternalEvent) string {
	if response := types.ToString(event["response"]); response != "" {
		return response
	}
	return types.ToString(event["all_headers"]) + types.ToString(event["body"])
}

// truncateResponse cuts response to -response-size-save: 0 saves no response,
// and a negative size saves all of it.
func (request *Request) truncateResponse(response interface{}) string {
	limit := request.options.Options.ResponseSaveSize
	if limit == 0 {
		return ""
	}
	return output.TruncateResponse(types.ToString(response), limit)
}

// dslHeaderNames caches the name a header takes in the DSL map: the lowercased
// name with dashes as underscores. A response repeats the same few dozen names,
// and rebuilding each one per response costs two allocations per header. The
// cache is bounded by count and by name length, and it copies each name, so a
// server that invents long names cannot pin memory here.
var dslHeaderNames sync.Map

var dslHeaderNamesCount atomic.Int64

// dslHeaderNamesMu serializes the miss path, so the capacity check and the store
// that follows it are one step: without it two misses for distinct names can both
// pass a check taken at the cap and the map ends up over it.
var dslHeaderNamesMu sync.Mutex

const (
	// dslHeaderNamesMax bounds the number of cached names; the names of real
	// responses fit in it.
	dslHeaderNamesMax = 4096
	// dslHeaderNameMaxLen is the longest name kept. Longer names are still
	// normalised, just not cached: the transport allows header names up to
	// several megabytes, and a cached key would hold one for the life of the
	// process.
	dslHeaderNameMaxLen = 64
)

func dslHeaderName(name string) string {
	if cached, ok := dslHeaderNames.Load(name); ok {
		return cached.(string)
	}
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "-", "_"))
	// A cache that is full takes no lock: the pre-check can read a stale count,
	// and a stale value only sends a miss to the locked check, which decides.
	if len(name) <= dslHeaderNameMaxLen && dslHeaderNamesCount.Load() < dslHeaderNamesMax {
		dslHeaderNamesMu.Lock()
		if dslHeaderNamesCount.Load() < dslHeaderNamesMax {
			if _, loaded := dslHeaderNames.LoadOrStore(strings.Clone(name), strings.Clone(normalized)); !loaded {
				dslHeaderNamesCount.Add(1)
			}
		}
		dslHeaderNamesMu.Unlock()
	}
	return normalized
}
