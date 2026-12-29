// Package boundedread reads local files and streams with a maximum size, so a
// huge or hostile input fails with a clear error instead of being buffered
// whole into memory.
package boundedread

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

const (
	// MaxKeyFileSize is the largest certificate or private key file accepted.
	MaxKeyFileSize int64 = 1 << 20 // 1 MiB
	// MaxSpecFileSize is the largest OpenAPI/Swagger spec or variable dump
	// file accepted. It matches the limit used when downloading specs.
	MaxSpecFileSize int64 = 10 << 20 // 10 MiB
)

// ErrTooLarge is returned when the input is bigger than the allowed size.
var ErrTooLarge = errors.New("input exceeds the maximum allowed size")

// ReadAll reads r completely and fails with ErrTooLarge when it holds more
// than max bytes.
func ReadAll(r io.Reader, max int64) ([]byte, error) {
	// max+1 is the read cap: one byte past the limit is what proves the input
	// is over it. At math.MaxInt64 that addition overflows to a negative count,
	// which io.LimitReader reads as "stop at once", so the cap stays at the
	// maximum there and the input is read in full.
	limit := max
	if max < math.MaxInt64 {
		limit = max + 1
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrTooLarge, max)
	}
	return data, nil
}

// ReadFile reads the named file and fails with ErrTooLarge when it holds more
// than max bytes. The size is checked before reading, and the read itself is
// capped for files that grow or report no size.
func ReadFile(name string, max int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if info, err := f.Stat(); err == nil && info.Size() > max {
		return nil, fmt.Errorf("%s: %w (limit %d bytes)", name, ErrTooLarge, max)
	}
	data, err := ReadAll(f, max)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, nil
}
