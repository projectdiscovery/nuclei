//go:build !linux && !darwin

package generators

import (
	"os"
	"time"
)

// changeTimeOf reports that this platform exposes no inode change time to
// compare, so freshness rests on size and modification time alone.
func changeTimeOf(info os.FileInfo) (time.Time, bool) {
	return time.Time{}, false
}
