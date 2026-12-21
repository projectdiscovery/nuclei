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
	if err := os.Truncate(path, 0); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errors.Wrap(err, "cannot clear report file")
	}
	return nil
}
