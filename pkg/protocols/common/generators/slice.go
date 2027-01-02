package generators

import "strings"

// SliceToMap converts a slice of strings to map of string splitting each item at sep as "key sep value"
func SliceToMap(s []string, sep string) map[string]interface{} {
	m := make(map[string]interface{})
	for _, sliceItem := range s {
		key, value, found := strings.Cut(sliceItem, sep)
		if found && key != "" {
			m[key] = value
		}
	}
	return m
}
