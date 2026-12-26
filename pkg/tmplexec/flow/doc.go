// Package flow executes a template whose requests are driven by a javascript
// flow instead of running in order.
//
// The flow script calls a protocol function — http(), dns(), network() and so
// on — with a request id or with nothing to run every request of that protocol.
// Each call returns the match status of the requests it ran: true when one of
// them matched, even if another of them failed, so a script cannot use it to
// detect every failed request. The script decides what runs next:
// `if (http(1)) { http(2) }`, a loop over the values an earlier request
// extracted, or nothing at all.
//
// Values move between requests through the template context. A request's
// internal extractors write their values there, set() writes one from the
// script, and an extractor that produced several values keeps the list in the
// context. A request that does not iterate all values renders the first value
// of such a list, while a request that iterates all values receives the whole
// list and sends one request per value. A script that wants one value at a time
// iterates the list itself. The `template` object mirrors the same context,
// refreshed after every request, so a script reads what an earlier request
// produced or set.
//
// A failed request is reported once for the whole flow. When the script finishes
// without an error of its own, the executor collects the errors of the requests
// it ran and returns them together, and the engine logs that one error and warns
// about it; a script that throws returns that error instead. It does not warn
// per request, unlike the generic and multiprotocol engines, which run a
// template's blocks in order and report each block that fails on its own. A
// script that wants to react to a failure does so itself: a call returns the
// match status of what it ran, not whether every request succeeded.
package flow
