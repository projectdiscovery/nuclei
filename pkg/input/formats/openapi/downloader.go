package openapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/retryablehttp-go"
)

// OpenAPIDownloader implements the SpecDownloader interface for OpenAPI 3.0 specs
type OpenAPIDownloader struct{}

// NewDownloader creates a new OpenAPI downloader
func NewDownloader() formats.SpecDownloader {
	return &OpenAPIDownloader{}
}

// This function downloads an OpenAPI 3.0 spec from the given URL and saves it to tmpDir
func (d *OpenAPIDownloader) Download(urlStr, tmpDir string, httpClient *retryablehttp.Client) (string, error) {
	// Validate URL format, OpenAPI 3.0 specs are typically JSON
	if !strings.HasSuffix(urlStr, ".json") {
		return "", fmt.Errorf("URL does not appear to be an OpenAPI JSON spec")
	}

	const maxSpecSizeBytes = 10 * 1024 * 1024 // 10MB

	// Use provided httpClient or create a fallback
	var client *http.Client
	if httpClient != nil {
		client = httpClient.HTTPClient
	} else {
		// Fallback to simple client if no httpClient provided
		client = &http.Client{Timeout: 30 * time.Second}
	}

	resp, err := client.Get(urlStr)
	if err != nil {
		return "", errors.Wrap(err, "failed to download OpenAPI spec")
	}

	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d when downloading OpenAPI spec", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxSpecSizeBytes))
	if err != nil {
		return "", errors.Wrap(err, "failed to read response body")
	}

	// Validate it's a valid JSON and has OpenAPI structure
	var spec map[string]interface{}
	if err := json.Unmarshal(bodyBytes, &spec); err != nil {
		return "", fmt.Errorf("downloaded content is not valid JSON: %w", err)
	}

	// Check if it's an OpenAPI 3.0 spec
	if openapi, exists := spec["openapi"]; exists {
		if openapiStr, ok := openapi.(string); ok && strings.HasPrefix(openapiStr, "3.") {
			// Valid OpenAPI 3.0 spec
		} else {
			return "", fmt.Errorf("not a valid OpenAPI 3.0 spec (found version: %v)", openapi)
		}
	} else {
		return "", fmt.Errorf("not an OpenAPI spec (missing 'openapi' field)")
	}

	// Resolve servers against the URL the spec was finally served from: after a
	// redirect (a CDN, a docs host) the requested URL is not where relative
	// server paths and the default server belong.
	parsedURL := resp.Request.URL
	if parsedURL == nil {
		var parseErr error
		if parsedURL, parseErr = url.Parse(urlStr); parseErr != nil {
			return "", errors.Wrap(parseErr, "failed to parse URL")
		}
	}
	host := parsedURL.Host
	scheme := parsedURL.Scheme
	if scheme == "" {
		scheme = "https"
	}

	// Add servers section if missing or empty
	servers, exists := spec["servers"]
	if !exists || servers == nil {
		spec["servers"] = []map[string]interface{}{{"url": scheme + "://" + host}}
	} else if serverList, ok := servers.([]interface{}); ok && len(serverList) == 0 {
		spec["servers"] = []map[string]interface{}{{"url": scheme + "://" + host}}
	} else if ok {
		resolveRelativeServers(serverList, parsedURL)
	}

	// Marshal back to JSON
	modifiedJSON, err := json.Marshal(spec)
	if err != nil {
		return "", errors.Wrap(err, "failed to marshal modified spec")
	}

	// Create output directory
	openapiDir := filepath.Join(tmpDir, "openapi")
	if err := os.MkdirAll(openapiDir, 0755); err != nil {
		return "", errors.Wrap(err, "failed to create openapi directory")
	}

	// A unique name per download: a name built from the clock second made two
	// specs downloaded in the same second overwrite each other.
	file, err := os.CreateTemp(openapiDir, "openapi-spec-*.json")
	if err != nil {
		return "", fmt.Errorf("failed to create file: %w", err)
	}
	filePath := file.Name()

	defer func() {
		_ = file.Close()
	}()

	if _, writeErr := file.Write(modifiedJSON); writeErr != nil {
		_ = os.Remove(filePath)
		return "", errors.Wrap(writeErr, "failed to write OpenAPI spec to file")
	}

	return filePath, nil
}

// SupportedExtensions returns the list of supported file extensions for OpenAPI
func (d *OpenAPIDownloader) SupportedExtensions() []string {
	return []string{".json"}
}

var serverVariableBraces = strings.NewReplacer("%7B", "{", "%7b", "{", "%7D", "}", "%7d", "}")

// resolveRelativeServers rewrites relative server URLs, such as "/v1", against
// the URL the spec was downloaded from, as the OpenAPI specification
// describes. Without it the generated requests have no scheme or host and
// every operation fails.
func resolveRelativeServers(servers []interface{}, specURL *url.URL) {
	for _, entry := range servers {
		server, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		raw, ok := server["url"].(string)
		if !ok || raw == "" {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil || ref.Scheme != "" || ref.Host != "" {
			continue
		}
		resolved := specURL.ResolveReference(ref)
		resolved.RawQuery, resolved.Fragment = "", ""
		// url.URL.String percent-encodes the braces of {variable} placeholders,
		// which would break the variable substitution that follows.
		server["url"] = serverVariableBraces.Replace(resolved.String())
	}
}
