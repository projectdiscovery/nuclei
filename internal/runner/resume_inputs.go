package runner

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// inputsDigest identifies the ordered list of inputs a scan iterates, which is
// what the resume positions of a checkpoint are indexes into.
//
// The order is part of the identity: a position means "the nth input", so the
// same targets in another order are another list. So is the address a target is
// pinned to, since it changes where the requests go. Every field is
// length-prefixed, so an input that contains the separator cannot make two
// different lists hash alike.
func inputsDigest(target provider.InputProvider) string {
	digest := sha256.New()
	profiles := digestTargetProfiles(target)
	target.Iterate(func(value *contextargs.MetaInput) bool {
		writeDigestField(digest, value.Input)
		writeDigestField(digest, value.CustomIP)
		// Which templates a target runs is part of what its position means.
		// When a profile changes the templates two targets run, the same
		// positions now describe another work list, and a resumed scan would
		// skip the target that should run.
		if profiles != nil {
			writeDigestField(digest, selectionKey(profiles.For(value)))
		}
		// A raw request is more than its URL: -im openapi and burp inputs carry
		// the method, body and raw request, and the engine runs those, not the
		// bare URL. Two lists that differ only in a method are two lists.
		//
		// RequestResponse.ID is not enough here: it hashes Request.Raw alone
		// (pkg/input/types/http.go:216), so a request built from a method and a
		// body with no raw form hashes the same as any other.
		if value.ReqResp != nil {
			writeDigestField(digest, value.ReqResp.URL.String())
			if request := value.ReqResp.Request; request != nil {
				writeDigestField(digest, request.Method)
				writeDigestField(digest, request.Body)
				writeDigestField(digest, request.Raw)
			}
			// Passive scans run the response a capture entry carries, and path
			// params drive fuzzing, so both are part of the target too.
			if response := value.ReqResp.Response; response != nil {
				writeDigestField(digest, response.Raw)
			}
			if len(value.ReqResp.PathParams) > 0 {
				keys := make([]string, 0, len(value.ReqResp.PathParams))
				for key := range value.ReqResp.PathParams {
					keys = append(keys, key)
				}
				slices.Sort(keys)
				for _, key := range keys {
					writeDigestField(digest, key)
					writeDigestField(digest, value.ReqResp.PathParams[key])
				}
			}
		}

		return true
	})

	return hex.EncodeToString(digest.Sum(nil))
}

// digestTargetProfiles returns the per-target profiles of the input provider, or
// nil when no target carries one.
func digestTargetProfiles(target provider.InputProvider) *targetprofile.Registry {
	profiled, ok := target.(interface {
		TargetProfiles() *targetprofile.Registry
	})
	if !ok {
		return nil
	}
	profiles := profiled.TargetProfiles()
	if profiles == nil || !profiles.Scoped() {
		return nil
	}
	return profiles
}

// selectionKey is the identity of one target's template selection, empty when
// every template applies to it.
func selectionKey(selection protocols.TemplateSelection) string {
	keyed, ok := selection.(interface{ Key() string })
	if !ok {
		return ""
	}
	return keyed.Key()
}

// writeDigestField writes one length-prefixed field of the digest input.
func writeDigestField(digest hash.Hash, value string) {
	var length [8]byte

	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write([]byte(value))
}

// applyInputsDigest records the input list this run iterates and drops the
// saved positions of a checkpoint that describes another list.
//
// It runs once the list is final, which is not the case in New: -uncover adds
// the hosts the loaded templates ask for, and preflight replaces the provider
// with a view that keeps only the targets with the ports a template needs. A
// digest taken before those changes describes a list the engine never iterates,
// so the positions it guards are applied to other targets.
func (r *Runner) applyInputsDigest() {
	if r.resumeCfg == nil {
		return
	}
	// The question is whether New loaded a checkpoint, not whether the file is
	// still on disk: ShouldLoadResume reads the path, so a checkpoint deleted or
	// renamed after it was loaded would skip the comparison and leave positions
	// compiled that index into a list this run does not iterate. A scan that
	// loaded nothing pays nothing: the pass is not free on a large list.
	if !r.resumeCfgLoaded {
		// A save that ran before the list was final, as the hang monitor's does
		// during preflight, cached the digest of a list this run no longer
		// iterates. Nothing in a fresh scan compares against it, and a later
		// save would write it beside positions that index the final list, so the
		// cache is dropped here rather than reused.
		r.resumeInputsDigestMu.Lock()
		r.resumeInputsDigest = ""
		r.resumeInputsDigestMu.Unlock()
		return
	}

	r.resumeInputsDigestMu.Lock()
	dropped, mismatch := r.resumeCfg.ApplyInputsDigest(r.recordInputsDigest())
	r.resumeInputsDigestMu.Unlock()
	if !mismatch {
		return
	}

	// The dropped entries took their skip ranges with them: the checkpoint now
	// holds no positions, so nothing has to be recompiled for the scan to run
	// every target of the list it iterates.
	if r.Logger != nil {
		r.Logger.Warning().Msgf("The input list changed since the resume file was written: running every target, and dropping the saved progress of %d template(s)", dropped)
	}
}

// recordInputsDigest takes the digest of the current input list and stores it
// for the checkpoint this run writes. The caller holds resumeInputsDigestMu.
func (r *Runner) recordInputsDigest() string {
	r.resumeInputsDigest = inputsDigest(r.inputProvider)

	return r.resumeInputsDigest
}

// savedInputsDigest returns the digest of this run's input list, taking it now
// if the checkpoint is saved before the scan took it, as an interrupt that
// arrives early does. A loaded checkpoint keeps its own digest until the final
// list is applied, so its saved positions are not paired with another list's
// digest.
func (r *Runner) savedInputsDigest() string {
	r.resumeInputsDigestMu.Lock()
	defer r.resumeInputsDigestMu.Unlock()

	return r.savedInputsDigestLocked()
}

// savedInputsDigestLocked is savedInputsDigest for a caller that already holds
// resumeInputsDigestMu, so it can keep the list unchanged until the checkpoint
// that pairs the digest with positions has been taken.
func (r *Runner) savedInputsDigestLocked() string {
	if r.resumeInputsDigest == "" && !r.resumeCfgLoaded && r.inputProvider != nil {
		r.resumeInputsDigest = inputsDigest(r.inputProvider)
	}

	return r.resumeInputsDigest
}
