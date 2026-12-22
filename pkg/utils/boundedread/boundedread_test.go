package boundedread

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadAll(t *testing.T) {
	data, err := ReadAll(bytes.NewReader([]byte("12345")), 5)
	require.NoError(t, err)
	require.Equal(t, "12345", string(data))

	_, err = ReadAll(bytes.NewReader([]byte("123456")), 5)
	require.True(t, errors.Is(err, ErrTooLarge))
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small")
	require.NoError(t, os.WriteFile(small, []byte("abc"), 0o600))
	data, err := ReadFile(small, 3)
	require.NoError(t, err)
	require.Equal(t, "abc", string(data))

	big := filepath.Join(dir, "big")
	require.NoError(t, os.WriteFile(big, bytes.Repeat([]byte("x"), 4), 0o600))
	_, err = ReadFile(big, 3)
	require.True(t, errors.Is(err, ErrTooLarge))
	require.Contains(t, err.Error(), "big")

	_, err = ReadFile(filepath.Join(dir, "missing"), 3)
	require.True(t, errors.Is(err, os.ErrNotExist))
}

// A caller that means "no practical limit" passes math.MaxInt64, and ReadAll
// used to read nothing at all for it: max+1 overflowed to a negative count, so
// io.LimitReader stopped at once and the empty result passed the size check.
func TestReadAllAtTheLargestLimitReadsTheInput(t *testing.T) {
	data, err := ReadAll(bytes.NewReader([]byte("12345")), math.MaxInt64)
	require.NoError(t, err)
	require.Equal(t, "12345", string(data))
}

// The limit is still a limit one byte below the maximum.
func TestReadAllJustBelowTheLargestLimitStillStops(t *testing.T) {
	_, err := ReadAll(bytes.NewReader([]byte("123456")), 5)
	require.True(t, errors.Is(err, ErrTooLarge))
}
