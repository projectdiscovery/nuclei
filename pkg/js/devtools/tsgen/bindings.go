package tsgen

import (
	"os"
	"path/filepath"
	"regexp"
)

// boundNamePattern matches the keys of gojs.Objects in generated bindings,
// e.g. `"Open": lib_net.Open,`.
var boundNamePattern = regexp.MustCompile(`(?m)^\s*"([A-Za-z0-9_]+)":\s`)

// BoundNames returns the names a module exports to javascript, read from its
// generated go bindings in dir (for example pkg/js/generated/go/libnet).
// It returns nil when the module has no bindings.
func BoundNames(dir string) (map[string]bool, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		return nil, err
	}
	names := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		for _, match := range boundNamePattern.FindAllStringSubmatch(string(data), -1) {
			names[match[1]] = true
		}
	}
	return names, nil
}

// FilterUnboundFunctions drops functions that are not exported to javascript.
// Exported go helpers used by other packages (such as net.Dial) are not
// callable from scripts and must not be documented. Classes and interfaces
// are kept since they also describe values returned by bound functions.
// A nil bound set keeps every entity.
func FilterUnboundFunctions(entities []Entity, bound map[string]bool) []Entity {
	if bound == nil {
		return entities
	}
	out := entities[:0:0]
	for _, e := range entities {
		if e.Type == "function" && !bound[e.Name] {
			continue
		}
		out = append(out, e)
	}
	return out
}
