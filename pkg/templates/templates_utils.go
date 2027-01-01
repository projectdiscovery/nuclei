package templates

import "github.com/projectdiscovery/nuclei/v3/pkg/protocols"

// HasRequest returns true if the given requests slice is non-empty.
//
// If n is provided, it checks for more than n requests.
func HasRequest[T protocols.Request](requests []T, n ...int) bool {
	if len(n) > 0 {
		return len(requests) > n[0]
	}

	return len(requests) > 0
}

// HasDNSRequest returns true if the template has a DNS request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasDNSRequest(n ...int) bool {
	return HasRequest(t.RequestsDNS, n...)
}

// HasFileRequest returns true if the template has a File request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasFileRequest(n ...int) bool {
	return HasRequest(t.RequestsFile, n...)
}

// HasHTTPRequest returns true if the template has an HTTP request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasHTTPRequest(n ...int) bool {
	return HasRequest(t.RequestsHTTP, n...)
}

// HasHeadlessRequest returns true if the template has a Headless protocol
// request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasHeadlessRequest(n ...int) bool {
	return HasRequest(t.RequestsHeadless, n...)
}

// HasNetworkRequest returns true if the template has a Network protocol
// request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasNetworkRequest(n ...int) bool {
	return HasRequest(t.RequestsNetwork, n...)
}

// HasSSLRequest returns true if the template has an SSL request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasSSLRequest(n ...int) bool {
	return HasRequest(t.RequestsSSL, n...)
}

// HasWebsocketRequest returns true if the template has a Websocket protocol
// request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasWebsocketRequest(n ...int) bool {
	return HasRequest(t.RequestsWebsocket, n...)
}

// HasWHOISRequest returns true if the template has a WHOIS request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasWHOISRequest(n ...int) bool {
	return HasRequest(t.RequestsWHOIS, n...)
}

// HasCodeRequest returns true if the template has a Code request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasCodeRequest(n ...int) bool {
	return HasRequest(t.RequestsCode, n...)
}

// HasJavascriptRequest returns true if the template has a Javascript protocol
// request.
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasJavascriptRequest(n ...int) bool {
	return HasRequest(t.RequestsJavascript, n...)
}

// IsUnsignedJavascriptTemplate returns true if the template has a Javascript
// protocol request but no verified template signature.
func (t *Template) IsUnsignedJavascriptTemplate() bool {
	return t.HasJavascriptRequest() && !t.Verified
}

// HasQueueRequests returns true if the template has queued requests.
//
// Queued requests contain all template requests in order (both protocol &
// request order).
//
// If n is provided, it checks for more than n requests.
func (t *Template) HasQueueRequests(n ...int) bool {
	return HasRequest(t.RequestsQueue, n...)
}

// HasWorkflows returns true if the template has workflows defined.
func (t *Template) HasWorkflows() bool {
	return len(t.Workflows) > 0
}

// IsFuzzableRequest returns true if the template has at least one request with
// fuzzing configured.
//
// Currently, it checks across HTTP and Headless requests.
func (t *Template) IsFuzzableRequest() bool {
	if t.HasHTTPRequest() {
		for _, request := range t.RequestsHTTP {
			if request != nil && request.HasFuzzing() {
				return true
			}
		}
	}

	if t.HasHeadlessRequest() {
		for _, request := range t.RequestsHeadless {
			if request != nil && request.HasFuzzing() {
				return true
			}
		}
	}

	return false
}

// IsFlowTemplate returns true if the template has a flow defined.
func (template *Template) IsFlowTemplate() bool {
	return template.Flow != "" && len(template.Flow) > 0
}

// IsGlobalMatchersTemplate returns true if the template has global matchers
// defined.
func (template *Template) IsGlobalMatchersTemplate() bool {
	return template.Options != nil &&
		template.Options.GlobalMatchers != nil &&
		template.Options.GlobalMatchers.HasMatchers()
}

// IsOriginScoped reports whether the template's requests depend only on the
// target's origin. Such a template produces identical requests for every target
// that shares an origin, so running it once per origin loses nothing.
//
// Only http-only templates qualify: another protocol block makes the answer
// unclear, and answering conservatively costs a duplicate rather than a miss.
func (template *Template) IsOriginScoped() bool {
	if len(template.RequestsHTTP) == 0 || template.Flow != "" {
		return false
	}
	if len(template.RequestsDNS)+len(template.RequestsFile)+len(template.RequestsNetwork)+
		len(template.RequestsHeadless)+len(template.RequestsSSL)+len(template.RequestsWebsocket)+
		len(template.RequestsWHOIS)+len(template.RequestsCode)+len(template.RequestsJavascript) > 0 {
		return false
	}
	for _, request := range template.RequestsHTTP {
		if request == nil || !request.IsOriginScoped() {
			return false
		}
	}
	return true
}

// HasExtractors reports whether the template (or any template merged into a
// clustered executer) declares at least one extractor.
func (template *Template) HasExtractors() bool {
	if template == nil {
		return false
	}
	if clusterExecuter, ok := template.Executer.(*ClusterExecuter); ok {
		for _, op := range clusterExecuter.operators {
			if op != nil && op.operator != nil && len(op.operator.Extractors) > 0 {
				return true
			}
		}
	}
	for _, req := range template.RequestsHTTP {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsDNS {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsFile {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsNetwork {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsHeadless {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsSSL {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsWebsocket {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsWHOIS {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsCode {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	for _, req := range template.RequestsJavascript {
		if req != nil && len(req.Extractors) > 0 {
			return true
		}
	}
	return false
}
