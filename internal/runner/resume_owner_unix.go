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
	if err := file.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
		// an unprivileged member of the group cannot hand the file to its owner, but
		// the group is what keeps a shared checkpoint usable by everyone in it
		_ = file.Chown(-1, int(stat.Gid))
	}
}
