//go:build !race

package compiler

import "time"

const (
	quickScriptBudget = 300 * time.Millisecond
	quickQueueRelease = 200 * time.Millisecond
)
