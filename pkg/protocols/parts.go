package protocols

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
)

// numberedPartSuffix matches the numbered copies of a part a template can read
// with req-condition, such as body_1 or status_code_2. The number is not part
// of the published name, the base name is.
var numberedPartSuffix = regexp.MustCompile(`^(.+)_[0-9]+$`)

// ValidateOperatorParts rejects a matcher or extractor that names a part the
// protocol does not publish.
//
// Each protocol publishes the parts a template may read in its
// RequestPartDefinitions map, and that map is the only place the names exist.
// A part outside it compiles, runs, and never finds anything, which reads to a
// template author exactly like the response not carrying what they look for.
// Naming the protocol, the part and the valid set at load time turns that into
// an error the author can act on.
func ValidateOperatorParts(protocolName string, definitions map[string]string, operatorsList *operators.Operators) error {
	if operatorsList == nil || len(definitions) == 0 {
		return nil
	}

	valid := make(map[string]struct{}, len(definitions))
	for key := range definitions {
		for _, alias := range strings.Split(key, ",") {
			if alias = strings.TrimSpace(alias); alias != "" {
				valid[alias] = struct{}{}
			}
		}
	}

	validNames := make([]string, 0, len(valid))
	for name := range valid {
		validNames = append(validNames, name)
	}
	sort.Strings(validNames)
	validSet := strings.Join(validNames, ", ")

	check := func(kind string, position int, part string) error {
		if part == "" {
			return nil
		}
		if _, ok := valid[part]; ok {
			return nil
		}
		if numbered := numberedPartSuffix.FindStringSubmatch(part); numbered != nil {
			if _, ok := valid[numbered[1]]; ok {
				return nil
			}
		}
		return fmt.Errorf("%s %s %d references the unknown part %q; %s parts are: %s",
			protocolName, kind, position+1, part, protocolName, validSet)
	}

	for index, matcher := range operatorsList.Matchers {
		if matcher == nil {
			continue
		}
		if err := check("matcher", index, matcher.Part); err != nil {
			return err
		}
	}
	for index, extractor := range operatorsList.Extractors {
		if extractor == nil {
			continue
		}
		if err := check("extractor", index, extractor.Part); err != nil {
			return err
		}
	}
	return nil
}
