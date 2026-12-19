package matchers

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/antchfx/xpath"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

var commonExpectedFields = []string{"Type", "Condition", "Name", "MatchAll", "Negative", "Internal"}

// Validate perform initial validation on the matcher structure
func (matcher *Matcher) Validate() error {
	// Build a map of YAML‐tag names that are actually set (non-zero) in the matcher.
	matcherMap := make(map[string]interface{})
	val := reflect.ValueOf(*matcher)
	typ := reflect.TypeOf(*matcher)
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		// skip internal / unexported or opt-out fields
		yamlTag := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if yamlTag == "" || yamlTag == "-" {
			continue
		}
		if val.Field(i).IsZero() {
			continue
		}
		matcherMap[yamlTag] = struct{}{}
	}
	var err error

	var expectedFields []string
	var requiredField string
	var valueCount int
	switch matcher.matcherType {
	case DSLMatcher:
		requiredField, valueCount = "dsl", len(matcher.DSL)
		expectedFields = append(commonExpectedFields, "DSL")
	case StatusMatcher:
		requiredField, valueCount = "status", len(matcher.Status)
		expectedFields = append(commonExpectedFields, "Status", "Part")
	case SizeMatcher:
		requiredField, valueCount = "size", len(matcher.Size)
		expectedFields = append(commonExpectedFields, "Size", "Part")
	case WordsMatcher:
		requiredField, valueCount = "words", len(matcher.Words)
		expectedFields = append(commonExpectedFields, "Words", "Part", "Encoding", "CaseInsensitive", "Offset")
	case BinaryMatcher:
		requiredField, valueCount = "binary", len(matcher.Binary)
		expectedFields = append(commonExpectedFields, "Binary", "Part", "Encoding", "CaseInsensitive", "Offset")
	case RegexMatcher:
		requiredField, valueCount = "regex", len(matcher.Regex)
		expectedFields = append(commonExpectedFields, "Regex", "Part", "Encoding", "CaseInsensitive", "Offset")
	case XPathMatcher:
		requiredField, valueCount = "xpath", len(matcher.XPath)
		expectedFields = append(commonExpectedFields, "XPath", "Part")
	case ErrorMatcher:
		expectedFields = append(commonExpectedFields, "Errors", "CaseInsensitive")
	case LLMMatcher:
		requiredField, valueCount = "prompt", len(matcher.Prompt)
		expectedFields = append(commonExpectedFields, "Prompt", "Expect", "Options", "MinConfidence", "MaxInputTokens", "AllowSole", "Part", "Inputs")
		if err := matcher.validateLLM(); err != nil {
			return err
		}

	}

	if err = checkFields(matcher, matcherMap, expectedFields...); err != nil {
		return err
	}

	if matcher.Offset != nil && *matcher.Offset < 0 {
		return fmt.Errorf("offset must be >= 0 (got %d)", *matcher.Offset)
	}
	if requiredField != "" && valueCount == 0 {
		return fmt.Errorf("%s matcher requires at least one %s value", matcher.matcherType, requiredField)
	}

	if err := matcher.validatePatternValues(); err != nil {
		return err
	}

	// validate the XPath query
	if matcher.matcherType == XPathMatcher {
		for _, query := range matcher.XPath {
			if _, err = xpath.Compile(query); err != nil {
				return err
			}
		}
	}
	return nil
}

// validatePatternValues rejects an empty binary or regex value.
//
// Both match every response: an empty binary pattern is contained in every
// corpus, and an empty regex matches at every position, so a template that
// carries one is an always-true check and the finding it produces is
// indistinguishable from a real one.
//
// An empty word is deliberately not rejected. It matches every response the same
// way, but published templates use it on purpose as an always-true matcher, so
// rejecting it would stop them loading. Empty regex and binary values have no
// published users.
func (matcher *Matcher) validatePatternValues() error {
	checks := []struct {
		field  string
		values []string
		reason string
	}{
		{"binary", matcher.Binary, "an empty binary pattern matches every response"},
		{"regex", matcher.Regex, "an empty regex matches every response"},
	}
	for _, check := range checks {
		if index := slices.Index(check.values, ""); index >= 0 {
			return fmt.Errorf("%s matcher value %d is empty: %s", check.field, index+1, check.reason)
		}
	}
	return nil
}

func checkFields(m *Matcher, matcherMap map[string]interface{}, expectedFields ...string) error {
	var foundUnexpectedFields []string
	for marshaledFieldName := range matcherMap {
		// revert back the marshaled name to the original field
		structFieldName, err := getFieldNameFromYamlTag(marshaledFieldName, *m)
		if err != nil {
			return err
		}
		if !sliceutil.Contains(expectedFields, structFieldName) {
			foundUnexpectedFields = append(foundUnexpectedFields, structFieldName)
		}
	}
	if len(foundUnexpectedFields) > 0 {
		return fmt.Errorf("matcher %s has unexpected fields: %s", m.matcherType, strings.Join(foundUnexpectedFields, ","))
	}
	return nil
}

func getFieldNameFromYamlTag(tagName string, object interface{}) (string, error) {
	reflectType := reflect.TypeOf(object)
	if reflectType.Kind() != reflect.Struct {
		return "", errors.New("the object must be a struct")
	}
	for idx := 0; idx < reflectType.NumField(); idx++ {
		field := reflectType.Field(idx)
		tagParts := strings.Split(field.Tag.Get("yaml"), ",")
		if len(tagParts) > 0 && tagParts[0] == tagName {
			return field.Name, nil
		}
	}
	return "", fmt.Errorf("field %s not found", tagName)
}

// validateLLM rejects llm matcher configurations that cannot be evaluated
// safely.
func (matcher *Matcher) validateLLM() error {
	// Every llm failure path reports "no match", so negating one turns an
	// unreachable provider, a timeout, or an unparsable answer into a finding on
	// every target. There is no safe way to invert a verdict that doubles as an
	// error signal.
	if matcher.Negative {
		return fmt.Errorf("llm matcher cannot be negative")
	}
	if matcher.MinConfidence != nil && (*matcher.MinConfidence < 0 || *matcher.MinConfidence > 1) {
		return fmt.Errorf("llm matcher min-confidence must be between 0 and 1, got %v", *matcher.MinConfidence)
	}
	if matcher.MaxInputTokens < 0 {
		return fmt.Errorf("llm matcher max-input-tokens cannot be negative, got %d", matcher.MaxInputTokens)
	}
	if len(matcher.Inputs) > 0 {
		// one input is a single response, which is what part already does; the
		// comparison only means something from two responses on
		if len(matcher.Inputs) < 2 {
			return fmt.Errorf("llm matcher inputs needs at least two entries, got %d", len(matcher.Inputs))
		}
		for index, input := range matcher.Inputs {
			if strings.TrimSpace(input) == "" {
				return fmt.Errorf("llm matcher inputs entry %d cannot be blank", index)
			}
		}
	}
	return nil
}
