// Package exportfile holds the file checks shared by the exporters that write
// their report when the scan ends.
package exportfile

import (
	"io"
	"os"

	"github.com/pkg/errors"
)

// CheckWritable reports whether path can be created or written, so an exporter
// that only writes at the end of a scan fails at startup and not after hours of
// scanning. A file this call creates is removed again; an existing entry is left
// untouched, including a symlink whose target does not exist yet: Lstat sees the
// link itself, so the cleanup below never removes a link it did not create.
func CheckWritable(path string) error {
	_, statErr := os.Lstat(path)
	created := os.IsNotExist(statErr)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return errors.Wrap(err, "cannot write report file")
	}
	_ = file.Close()
	if created {
		_ = os.Remove(path)
	}
	return nil
}

// IsSeekable reports whether writes to file can be placed at an offset. A pipe
// or a device cannot, and writing to one has to stay in order.
func IsSeekable(file *os.File) bool {
	_, err := file.Seek(0, io.SeekCurrent)
	return err == nil
}
