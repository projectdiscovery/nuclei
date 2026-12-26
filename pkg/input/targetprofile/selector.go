// Package targetprofile binds template selections to individual targets, so a
// single scan can run a different profile on each target.
//
// A target line is a JSON object whose keys mirror template profiles and CLI
// flags, and may pin the target to an ip:
//
//	{"target": "https://a.example", "tags": ["thinkphp"], "tech": ["php"]}
//	{"target": "https://b.example", "profile": "wordpress", "severity": ["high"]}
//	{"target": "https://c.example", "ip": "192.0.2.10"}
package targetprofile

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/nuclei/v3/internal/configuration"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	iputil "github.com/projectdiscovery/utils/ip"
	urlutil "github.com/projectdiscovery/utils/url"
)

const (
	keyTarget  = "target"
	keyProfile = "profile"
	keyIP      = "ip"

	keyTemplates       = "templates"
	keyTags            = "tags"
	keyExcludeTags     = "exclude-tags"
	keyIncludeTags     = "include-tags"
	keyAuthor          = "author"
	keyTemplateID      = "template-id"
	keyExcludeID       = "exclude-id"
	keySeverity        = "severity"
	keyExcludeSeverity = "exclude-severity"
	keyType            = "type"
	keyExcludeType     = "exclude-type"
	keyTech            = "tech"

	// keyTechVersion holds name=version pairs -auto-tech detected. It is not a
	// selector key, so a target line cannot set it.
	keyTechVersion       = "tech-version"
	techVersionSeparator = "="
)

// selectorKeys are the template selection keys a target line or profile may set.
var selectorKeys = []string{
	keyTemplates, keyTags, keyExcludeTags, keyIncludeTags, keyAuthor, keyTemplateID,
	keyExcludeID, keySeverity, keyExcludeSeverity, keyType, keyExcludeType, keyTech,
}

// selector is a raw template selection keyed by selector key.
type selector map[string][]string

// IsLine reports whether an input line is a target line rather than a plain target.
func IsLine(line string) bool {
	return strings.HasPrefix(strings.TrimSpace(line), "{")
}

// parseLine decodes a target line. Unknown keys are rejected so that a typo
// cannot silently widen the scan to every template.
func parseLine(line string) (target, profile, ip string, sel selector, err error) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return "", "", "", nil, fmt.Errorf("invalid target line %q: %w", line, err)
	}

	target, err = stringValue(raw, keyTarget)
	if err != nil {
		return "", "", "", nil, err
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", "", nil, fmt.Errorf("target line %q has no %q", line, keyTarget)
	}

	profile, err = stringValue(raw, keyProfile)
	if err != nil {
		return "", "", "", nil, err
	}
	ip, err = stringValue(raw, keyIP)
	if err != nil {
		return "", "", "", nil, err
	}
	if ip != "" {
		if ip, err = pinnedIP(target, ip); err != nil {
			return "", "", "", nil, fmt.Errorf("target %q: %w", target, err)
		}
	}
	delete(raw, keyTarget)
	delete(raw, keyProfile)
	delete(raw, keyIP)

	sel, ignored, err := toSelector(raw)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("target %q: %w", target, err)
	}
	if len(ignored) > 0 {
		return "", "", "", nil, fmt.Errorf("target %q: unknown keys %s (supported: target, ip, profile, %s)", target, strings.Join(ignored, ", "), strings.Join(selectorKeys, ", "))
	}
	return target, profile, ip, sel, nil
}

// pinnedIP validates the ip a target is pinned to and returns it in canonical
// form. Only a target with a hostname can be pinned: the hostname is kept for
// the Host header, SNI and template variables while connections go to the ip.
func pinnedIP(target, value string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() {
		return "", fmt.Errorf("invalid ip %q", value)
	}
	if iputil.IsCIDR(target) || asn.IsASN(target) {
		return "", errors.New("a CIDR or ASN target cannot have an ip")
	}
	parsed, err := urlutil.Parse(lowerScheme(target))
	if err != nil || parsed.Hostname() == "" || iputil.IsIP(parsed.Hostname()) {
		return "", errors.New("a target with an ip must have a hostname")
	}
	return addr.Unmap().String(), nil
}

// lowerScheme returns target with the scheme of a scheme:// URL lowercased.
// Input normalization runs in the input provider after a line is parsed, so a
// line can still carry an upper-case scheme here, and urlutil.Parse only
// accepts a lower-case one. Everything after the scheme is left untouched.
func lowerScheme(target string) string {
	i := strings.Index(target, "://")
	if i <= 0 {
		return target
	}
	scheme := target[:i]
	for _, r := range scheme {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '+', r == '-', r == '.':
		default:
			return target
		}
	}
	if strings.ToLower(scheme) == scheme {
		return target
	}
	return strings.ToLower(scheme) + target[i:]
}

// loadProfile reads the selection keys of a template profile. Keys that
// configure the whole scan (code, var, rate limits...) cannot apply to a single
// target and are returned as ignored.
func loadProfile(profile, templatesDir string) (selector, []string, error) {
	// Target lines often come from other tools, so a profile is only looked up
	// by ID inside the profiles directory and never read from a given path.
	if profile == "" || strings.ContainsAny(profile, `/\`) || filepath.Ext(profile) != "" {
		return nil, nil, fmt.Errorf("profile %q must be a profile ID from %s", profile, filepath.Join(templatesDir, "profiles"))
	}
	path, err := configuration.ResolveProfilePath(profile, templatesDir)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read profile %q: %w", path, err)
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("parse profile %q: %w", path, err)
	}
	sel, ignored, err := toSelector(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("profile %q: %w", path, err)
	}
	return sel, ignored, nil
}

// toSelector extracts selector keys from raw, returning the other keys as ignored.
func toSelector(raw map[string]any) (selector, []string, error) {
	sel := selector{}
	var ignored []string
	for key, value := range raw {
		if !slices.Contains(selectorKeys, key) {
			ignored = append(ignored, key)
			continue
		}
		values, err := stringList(value)
		if err != nil {
			return nil, nil, fmt.Errorf("key %q: %w", key, err)
		}
		if len(values) > 0 {
			sel[key] = values
		}
	}
	slices.Sort(ignored)
	return sel, ignored, nil
}

// merge returns base overridden by the keys set in override, the same way
// CLI flags override a profile.
func (base selector) merge(override selector) selector {
	merged := make(selector, len(base)+len(override))
	for key, values := range base {
		merged[key] = values
	}
	for key, values := range override {
		merged[key] = values
	}
	return merged
}

func stringValue(raw map[string]any, key string) (string, error) {
	value, ok := raw[key]
	if !ok || value == nil {
		return "", nil
	}
	str, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("key %q must be a string", key)
	}
	return str, nil
}

// stringList accepts a comma-separated string or a list of strings, matching
// how the equivalent CLI flags and profile keys are written.
func stringList(value any) ([]string, error) {
	var items []string
	switch v := value.(type) {
	case nil:
	case string:
		items = strings.Split(v, ",")
	case []any:
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected strings, got %T", item)
			}
			items = append(items, str)
		}
	default:
		return nil, fmt.Errorf("expected a string or a list of strings, got %T", value)
	}

	values := make([]string, 0, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values, nil
}
