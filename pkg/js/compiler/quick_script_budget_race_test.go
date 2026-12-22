//go:build race

package compiler

import "time"

// The race detector slows the interpreter several times over, and the budget
// exists to bound a runaway script rather than to measure speed. Both numbers
// are scaled together so the test keeps asserting that queueing does not
// consume the script's own budget: the queue wait plus the script's 150ms must
// outlast the budget, while the script on its own must fit well inside it.
const (
	quickScriptBudget = 2 * time.Second
	quickQueueRelease = 1900 * time.Millisecond
)
