// Package flow executes a template whose requests are driven by a javascript
// flow instead of running in order.
//
// The flow script calls a protocol function — http(), dns(), network() and so
// on — with a request id or with nothing to run every request of that protocol.
// Each call returns true when the request it ran matched, and the script decides
// what runs next: `if (http(1)) { http(2) }`, a loop over the values an earlier
// request extracted, or nothing at all.
//
// Values move between requests through the template context. A request's
// internal extractors write their values there, set() writes one from the
// script, and every request sees the context as it stands when it starts. The
// `template` object mirrors the same context, refreshed after every request and
// after every set(), so a script reads back what it just set.
//
// A failed request is reported once for the whole flow. The executor collects
// the errors of the requests it ran and returns them together, and the engine
// logs that one error and warns about it. It does not warn per request, unlike
// the generic and multiprotocol engines, which run a template's blocks in order
// and report each block that fails on its own. A script that wants to react to a
// failure does so itself: the protocol function of a request that failed returns
// false.
package flow
