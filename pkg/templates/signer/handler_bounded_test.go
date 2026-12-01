package signer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/boundedread"
)

func TestKeyHandlerRejectsOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("A"), int(boundedread.MaxKeyFileSize)+1)
	if err := os.WriteFile(filepath.Join(dir, CertFilename), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PrivateKeyFilename), big, 0o600); err != nil {
		t.Fatal(err)
	}
	k := &KeyHandler{}
	if err := k.ReadCert("NUCLEI_TEST_UNSET_CERT", dir); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("ReadCert: expected ErrTooLarge, got %v", err)
	}
	if err := k.ReadPrivateKey("NUCLEI_TEST_UNSET_KEY", dir); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("ReadPrivateKey: expected ErrTooLarge, got %v", err)
	}
	if len(k.UserCert) != 0 || len(k.PrivateKey) != 0 {
		t.Fatal("oversized content must not be loaded")
	}
}
