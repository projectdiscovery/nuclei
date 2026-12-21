//go:build race

package compiler

import "time"

// The race detector slows the interpreter several times over, and the budget
// exists to bound a runaway script rather than to measure speed. Both numbers
// are scaled together so the test keeps asserting that queueing does not
// consume the script's own budget.
const (
	quickScriptBudget = 2 * time.Second
	quickQueueRelease = 1200 * time.Millisecond
)
