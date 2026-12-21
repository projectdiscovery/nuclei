package generators

import (
	"os"
	"strings"
)

var envVars map[string]interface{}

func parseEnvVars() map[string]interface{} {
	sliceEnvVars := os.Environ()
	parsedEnvVars := make(map[string]interface{}, len(sliceEnvVars))
	for _, envVar := range sliceEnvVars {
		key, val, _ := strings.Cut(envVar, "=")
		parsedEnvVars[key] = val
	}
	return parsedEnvVars
}

// EnvVars returns a map with all environment variables into a map
func EnvVars() map[string]interface{} {
	if envVars == nil {
		envVars = parseEnvVars()
	}

	return envVars
}
