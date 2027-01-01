package http

import (
	"encoding/binary"
	"io"
	"slices"

	"github.com/cespare/xxhash"
)

// TmplClusterKey generates a unique key for the request
// to be used in the clustering process.
func (request *Request) TmplClusterKey() uint64 {
	h := xxhash.New()
	var buf [binary.MaxVarintLen64]byte
	writeInt := func(v int) {
		n := binary.PutVarint(buf[:], int64(v))
		_, _ = h.Write(buf[:n])
	}
	writeBool := func(v bool) {
		if v {
			buf[0] = 1
		} else {
			buf[0] = 0
		}
		_, _ = h.Write(buf[:1])
	}
	writeString := func(s string) {
		writeInt(len(s))
		_, _ = io.WriteString(h, s)
	}

	writeString(request.Method.String())
	writeInt(request.MaxRedirects)
	writeInt(request.MaxSize)
	writeBool(request.DisableCookie)
	writeBool(request.DisableHTTPCache)
	// The retry-after flag has no field here: a request that sets it is not
	// clusterable at all, and a byte for it would change the key of every
	// existing corpus entry, which replay matches on.
	writeBool(request.SkipSecretFile)
	writeBool(request.SkipVariablesCheck)
	writeBool(request.ForceReadAllBody)
	writeBool(request.Redirects)
	writeBool(request.HostRedirects)
	writeBool(request.ProtocolRedirects)
	writeString(request.DigestAuthUsername)
	writeString(request.DigestAuthPassword)

	writeInt(len(request.Path))
	for _, p := range request.Path {
		writeString(p)
	}

	writeInt(len(request.Headers))
	if len(request.Headers) > 0 {
		keys := make([]string, 0, len(request.Headers))
		for k := range request.Headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			writeString(k)
			writeString(request.Headers[k])
		}
	}

	return h.Sum64()
}

// IsClusterable returns true if the request is eligible to be clustered.
// A cluster sends its first member's request for every member, so a block that
// sends race_count copies would force its count on the others, or lose it to a
// plain first member (#8280). Without race_count, race sends what a plain block
// sends. A pipelined block is never clustered: the pipeline client writes its
// request differently from a plain block's, so a cluster would send one kind
// for the other. Self-contained, signed, analyzer, raw-response, and
// duration-reading requests are also excluded because they change request
// targeting, signing, or timing/response-sharing semantics.
// Error matchers are excluded: the cluster executer only shares responses, so
// a failed request would never reach them.
func (request *Request) IsClusterable() bool {
	if len(request.Payloads) > 0 || len(request.Fuzzing) > 0 || len(request.Raw) > 0 || len(request.Body) > 0 ||
		request.Unsafe || request.Pipeline || request.SelfContained || request.RetryAfter || request.Signature.Value != 0 ||
		request.Analyzer != nil || request.NeedsRequestCondition() || request.Name != "" ||
		request.readsRawResponse || request.readsDuration || request.sendsRaceCopies() || request.HasErrorMatchers() {
		return false
	}
	if request.options == nil && reads(request, "", "duration", "raw_body", "raw_response") {
		return false
	}
	return true
}
