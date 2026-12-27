//go:build unix

package runner

import (
	"io/fs"
	"os"
	"syscall"
)

// preserveResumeOwner gives the temporary file the owner of the checkpoint it is
// about to replace, so a save under sudo does not leave the checkpoint owned by
// root. The change goes through the descriptor, so a link another user put in the
// temporary file's place cannot redirect it. It is best effort: a filesystem or
// an unprivileged process may refuse the change, and that is not a reason to lose
// the checkpoint.
func preserveResumeOwner(file *os.File, previous fs.FileInfo) {
	if previous == nil {
		return
	}
	stat, ok := previous.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	_ = file.Chown(int(stat.Uid), int(stat.Gid))
}
