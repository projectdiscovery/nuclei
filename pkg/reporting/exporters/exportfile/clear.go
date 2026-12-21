package exportfile

import (
	"os"

	"github.com/pkg/errors"
)

// Clear empties an existing report file, so a scan that writes nothing at the
// end does not leave an earlier scan's report in its place. A file that does
// not exist yet is not an error: the exporter creates it when it has something
// to write.
func Clear(path string) error {
	// Stat follows a symlink, so a link to a report clears the report.
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errors.Wrap(err, "cannot clear report file")
	}

	// Only a regular file holds an earlier report. A report can also be a live
	// sink: -sarif-export /dev/null is a working invocation, and a character
	// device, fifo or socket has nothing to clear and cannot be truncated.
	if !info.Mode().IsRegular() {
		return nil
	}

	if err := os.Truncate(path, 0); err != nil {
		return errors.Wrap(err, "cannot clear report file")
	}
	return nil
}
