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

func TestShouldRegenerateKeys(t *testing.T) {
	if shouldRegenerateKeys(boundedread.ErrTooLarge) {
		t.Fatal("an oversized key file must not trigger key generation")
	}
	if !shouldRegenerateKeys(ErrNoCertificate) {
		t.Fatal("a missing certificate should still trigger key generation")
	}
}

func TestReadKeyFilesOversizedKeyWithMissingCert(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("A"), int(boundedread.MaxKeyFileSize)+1)
	if err := os.WriteFile(filepath.Join(dir, PrivateKeyFilename), big, 0o600); err != nil {
		t.Fatal(err)
	}
	err := readKeyFiles(&KeyHandler{}, dir)
	if !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	if shouldRegenerateKeys(err) {
		t.Fatal("an oversized private key must not be regenerated over")
	}
	if err := readKeyFiles(&KeyHandler{}, t.TempDir()); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("missing files should still allow regeneration, got %v", err)
	}
}

func TestKeyHandlerEnvFileOversizedReturnsError(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("A"), int(boundedread.MaxKeyFileSize)+1)
	file := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(file, big, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NUCLEI_TEST_BIG_CERT", file)
	t.Setenv("NUCLEI_TEST_BIG_KEY", file)
	k := &KeyHandler{}
	if err := k.ReadCert("NUCLEI_TEST_BIG_CERT", dir); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("ReadCert: expected ErrTooLarge, got %v", err)
	}
	if err := k.ReadPrivateKey("NUCLEI_TEST_BIG_KEY", dir); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("ReadPrivateKey: expected ErrTooLarge, got %v", err)
	}
}
