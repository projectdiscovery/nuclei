package generators

import (
	"os"
	"sync"

	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	envVars     map[string]interface{}
	envVarsOnce sync.Once
)

func parseEnvVars() map[string]interface{} {
	sliceEnvVars := os.Environ()
	parsedEnvVars := make(map[string]interface{}, len(sliceEnvVars))
	for _, envVar := range sliceEnvVars {
		key, _ := stringsutil.Before(envVar, "=")
		val, _ := stringsutil.After(envVar, "=")
		parsedEnvVars[key] = val
	}
	return parsedEnvVars
}

// EnvVars returns a map with all environment variables into a map.
//
// The environment is read once, on first use. The read is guarded because the
// payload that carries it is built per request, and two requests - or two
// engines - reach it at the same time; the callers only read the map it
// returns.
func EnvVars() map[string]interface{} {
	envVarsOnce.Do(func() {
		envVars = parseEnvVars()
	})

	return envVars
}
