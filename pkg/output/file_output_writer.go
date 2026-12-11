package output

import (
	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
)

// sinkWriter adapts a sink to the io.WriteCloser the writer fields hold. One
// record is one sink write, so a line is never torn, and the close reports what
// the sink hit instead of dropping it.
type sinkWriter struct {
	sink *sink.Sink
}

// Write writes one record.
func (w *sinkWriter) Write(data []byte) (int, error) {
	if err := w.sink.WriteLine(data); err != nil {
		return 0, err
	}

	return len(data) + 1, nil
}

// Close commits the artifact.
func (w *sinkWriter) Close() error {
	return w.sink.Close()
}
