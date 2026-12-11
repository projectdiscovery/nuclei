package runner

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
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
	target.Iterate(func(value *contextargs.MetaInput) bool {
		writeDigestField(digest, value.Input)
		writeDigestField(digest, value.CustomIP)

		return true
	})

	return hex.EncodeToString(digest.Sum(nil))
}

// writeDigestField writes one length-prefixed field of the digest input.
func writeDigestField(digest hash.Hash, value string) {
	var length [8]byte

	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write([]byte(value))
}
