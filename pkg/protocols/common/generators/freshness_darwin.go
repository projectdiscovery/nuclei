//go:build darwin

package generators

import (
	"os"
	"syscall"
	"time"
)

// changeTimeOf returns the inode change time of the file. The kernel updates it
// on every write, and unlike the modification time it cannot be set back by a
// copy that preserves timestamps, so it catches a rewrite that keeps the size
// and the modification time.
func changeTimeOf(info os.FileInfo) (time.Time, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(stat.Ctimespec.Sec), int64(stat.Ctimespec.Nsec)), true
}
