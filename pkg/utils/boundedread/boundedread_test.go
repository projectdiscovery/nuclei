package boundedread

import (
	"bytes"
	"errors"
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
