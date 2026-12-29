package generators

import (
	"bufio"
	"io"
	"os"
	"strings"

	"github.com/pkg/errors"
	pkgTypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/spf13/cast"
)

// loadPayloads loads the input payloads from a map to a data map
func (generator *PayloadGenerator) loadPayloads(payloads map[string]interface{}, templatePath string) (map[string][]string, error) {
	loadedPayloads := make(map[string][]string)

	for name, payload := range payloads {
		switch pt := payload.(type) {
		case string:
			// Fast path: if no newline, treat as file path
			if !strings.ContainsRune(pt, '\n') {
				filePayloads, err := generator.loadPayloadsFromFile(pt, templatePath)
				if err != nil {
					return nil, err
				}
				loadedPayloads[name] = filePayloads
				break
			}
			// Multiline inline payloads
			elements := strings.Split(pt, "\n")
			//golint:gomnd // this is not a magic number
			if len(elements) >= 2 {
				loadedPayloads[name] = elements
			} else {
				filePayloads, err := generator.loadPayloadsFromFile(pt, templatePath)
				if err != nil {
					return nil, err
				}
				loadedPayloads[name] = filePayloads
			}
		case interface{}:
			loadedPayloads[name] = cast.ToStringSlice(pt)
		}
	}
	return loadedPayloads, nil
}

// loadPayloadsFromFile reads the lines of a payload file.
//
// A file the default helper file loader resolves to a local path is read once
// for the whole scan: its lines are shared with every other template that
// names the same file, and a copy already read is handed out again while the
// file's size and modification time are unchanged. The returned slice is
// shared and must not be modified.
func (generator *PayloadGenerator) loadPayloadsFromFile(name, templatePath string) ([]string, error) {
	key, info, cacheable := generator.cacheablePayloadFile(name, templatePath)
	if !cacheable {
		return generator.readPayloadFile(name, templatePath)
	}
	if lines, ok := payloadFiles.get(key, info); ok {
		return lines, nil
	}
	// a second template that names the same file while the first one is
	// reading it waits for that read instead of holding its own copy
	return payloadFiles.readOnce(key, info, func() ([]string, error) {
		if lines, ok := payloadFiles.peek(key, info); ok {
			return lines, nil
		}
		lines, err := generator.readPayloadFile(name, templatePath)
		if err != nil {
			return nil, err
		}
		payloadFiles.noteFileRead()
		if unchangedOnDisk(key, info) {
			payloadFiles.put(key, info, lines)
		}
		return lines, nil
	})
}

// readPayloadFile reads a payload file through the loader and returns its lines.
func (generator *PayloadGenerator) readPayloadFile(name, templatePath string) ([]string, error) {
	file, err := generator.options.LoadHelperFile(name, templatePath, generator.catalog)
	if err != nil {
		return nil, errors.Wrap(err, "could not load payload file")
	}
	lines, err := readPayloadLines(file)
	if err != nil {
		return nil, errors.Wrapf(err, "could not load payloads from %s", name)
	}
	return lines, nil
}

// cacheablePayloadFile reports the cache key of a payload file and the file
// state the key was read from. It answers false when the content does not come
// from a local file the loader would open: a custom loader may serve anything,
// and a file the sandbox refuses is left to the loader's own error.
func (generator *PayloadGenerator) cacheablePayloadFile(name, templatePath string) (string, os.FileInfo, bool) {
	path, ok := generator.options.ResolveHelperFilePath(name, templatePath)
	if !ok {
		return "", nil, false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > payloadFiles.budget() {
		return "", nil, false
	}
	return path, info, true
}

// unchangedOnDisk reports whether a file still has the size and modification
// time it had before it was read, so lines read while the file was being
// rewritten are not stored under the state of the older content.
func unchangedOnDisk(path string, info os.FileInfo) bool {
	current, err := os.Stat(path)
	if err != nil {
		return false
	}
	if current.Size() != info.Size() || !current.ModTime().Equal(info.ModTime()) {
		return false
	}
	// a rewrite that keeps the size and the modification time still moves the
	// inode change time, where the platform exposes one
	before, hasBefore := changeTimeOf(info)
	after, hasAfter := changeTimeOf(current)
	if hasBefore && hasAfter && !before.Equal(after) {
		return false
	}
	return true
}

// readPayloadLines reads a payload file into lines. The returned slice is
// owned by the caller.
func readPayloadLines(file io.ReadCloser) ([]string, error) {
	var lines []string
	defer func() {
		_ = file.Close()
	}()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxPayloadLineSize+lineTerminatorBytes)
	firstLine := true
	for scanner.Scan() {
		text := scanner.Text()
		// A UTF-8 byte order mark (written by Windows editors) only appears
		// at the start of the file. Strip it from the first line alone: a
		// U+FEFF on a later line is payload data and must be preserved.
		if firstLine {
			text = strings.TrimPrefix(text, "\ufeff")
			firstLine = false
		}
		if text == "" {
			continue
		}
		lines = append(lines, text)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, pkgTypes.ErrNoMoreRequests) {
		if errors.Is(err, bufio.ErrTooLong) {
			return lines, errors.Wrapf(err, "a payload line may not be longer than %d bytes", maxPayloadLineSize)
		}
		return lines, err
	}
	return lines, nil
}
