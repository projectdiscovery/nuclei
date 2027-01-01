package signer

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/boundedread"
	"github.com/stretchr/testify/require"
)

func TestReadUserVerifierReportsOversizedCert(t *testing.T) {
	t.Setenv(CertEnvVarName, "")
	dir := t.TempDir()

	usr, err := readUserVerifier(dir)
	require.NoError(t, err)
	require.Nil(t, usr, "a missing cert is not an error")

	big := make([]byte, boundedread.MaxKeyFileSize+1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, CertFilename), big, 0600))
	usr, err = readUserVerifier(dir)
	require.Nil(t, usr)
	require.True(t, errors.Is(err, boundedread.ErrTooLarge), "got %v", err)
}
