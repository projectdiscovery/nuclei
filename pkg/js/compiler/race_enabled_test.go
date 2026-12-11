//go:build race

package compiler

// raceEnabled reports whether the race detector is on. sync.Pool drops a random
// share of Put calls under -race, so reuse counts are only meaningful without it.
const raceEnabled = true
