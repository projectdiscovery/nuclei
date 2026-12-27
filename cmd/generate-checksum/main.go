package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 3 {
		log.Fatalf("Usage: %s <templates-directory> <checksum-file>\n", os.Args[0])
	}
	checksumFile := os.Args[2]
	templatesDirectory := os.Args[1]

	file, err := os.Create(checksumFile)
	if err != nil {
		log.Fatalf("Could not create file: %s\n", err)
	}
	defer func() {
		_ = file.Close()
	}()

	if err := generateChecksums(templatesDirectory, file); err != nil {
		log.Fatalf("Could not walk directory: %s\n", err)
	}
}

func generateChecksums(templatesDirectory string, file io.StringWriter) error {
	return filepath.WalkDir(templatesDirectory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		pathIndex, err := filepath.Rel(templatesDirectory, path)
		if err != nil {
			return err
		}
		if pathIndex == "." {
			pathIndex = filepath.Base(templatesDirectory)
		}
		pathIndex = filepath.ToSlash(pathIndex)
		// Ignore items starting with dots
		if strings.HasPrefix(pathIndex, ".") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h := sha1.New()
		_, _ = io.Copy(h, bytes.NewReader(data))
		hash := hex.EncodeToString(h.Sum(nil))

		if _, err := file.WriteString(pathIndex + ":" + hash + "\n"); err != nil {
			return err
		}
		return nil
	})
}
