package protocolstate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/projectdiscovery/utils/memoize"
)

// memoizerMaxSize is the process-wide @memo helper cache capacity.
// Keys are the strings that MemoKey builds; values are the helper results.
const memoizerMaxSize = 10_000

var (
	Memoizer      *memoize.Memoizer
	memoKeySecret [32]byte
)

func init() {
	if _, err := rand.Read(memoKeySecret[:]); err != nil {
		panic(err)
	}
	var err error
	Memoizer, err = memoize.New(memoize.WithMaxSize(memoizerMaxSize))
	if err != nil {
		panic(err)
	}
}

// MemoKey builds the memoizer key of a function call from its name and
// arguments. The arguments are encoded as a JSON array, so values that hold the
// separator of a plain join (a password with ":" next to a user name) cannot
// make two different calls share a key, and the key is MACed with a
// process-local random key so credentials are not kept in clear text in the
// key space.
func MemoKey(function string, args ...any) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, function)
	for _, arg := range args {
		parts = append(parts, fmt.Sprint(arg))
	}
	payload, _ := json.Marshal(parts) // a []string always marshals
	mac := hmac.New(sha256.New, memoKeySecret[:])
	_, _ = mac.Write(payload)
	return function + ":" + hex.EncodeToString(mac.Sum(nil))
}
