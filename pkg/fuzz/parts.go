package fuzz

import (
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// executePartRule executes part rules based on type
func (rule *Rule) executePartRule(input *ExecuteRuleInput, payload ValueOrKeyValue, component component.Component) error {
	return rule.executePartComponent(input, payload, component)
}

// checkRuleApplicableOnComponent checks if a rule is applicable on given component
func (rule *Rule) checkRuleApplicableOnComponent(component component.Component) bool {
	if rule.Part != component.Name() && !sliceutil.Contains(rule.Parts, component.Name()) && rule.partType != requestPartType {
		return false
	}
	foundAny := false
	_ = component.Iterate(func(key string, value interface{}) error {
		if rule.matchComponentKeyOrValue(component, key, types.ToString(value)) {
			foundAny = true
			return io.EOF
		}
		return nil
	})
	return foundAny
}

// matchComponentKeyOrValue matches key/value filters for a component.
// For path components, percent-encoded segments are unescaped before matching
// value regexes so filters evaluate against decoded segment text.
func (rule *Rule) matchComponentKeyOrValue(comp component.Component, key, value string) bool {
	if comp != nil && comp.Name() == component.RequestPathComponent && len(rule.valuesRegex) > 0 && strings.ContainsRune(value, '%') {
		if decoded, err := url.PathUnescape(value); err == nil {
			value = decoded
		}
	}
	return rule.matchKeyOrValue(key, value)
}

// decodeComponentValue returns value as the target sees it. Path segments are
// kept percent-encoded for replay, so they are unescaped here; values of other
// components are returned as they are.
func decodeComponentValue(comp component.Component, value string) string {
	if comp != nil && comp.Name() == component.RequestPathComponent {
		if decoded, err := url.PathUnescape(value); err == nil {
			return decoded
		}
	}
	return value
}

// executePartComponent executes this rule on a given component and payload
func (rule *Rule) executePartComponent(input *ExecuteRuleInput, payload ValueOrKeyValue, ruleComponent component.Component) error {
	// Note: component needs to be cloned because they contain values copied by reference
	if payload.IsKV() {
		// for kv fuzzing
		return rule.executePartComponentOnKV(input, payload, ruleComponent.Clone())
	} else {
		// for value only fuzzing
		return rule.executePartComponentOnValues(input, payload.Value, payload.OriginalPayload, ruleComponent.Clone())
	}
}

// executePartComponentOnValues executes this rule on a given component and payload
// this supports both single and multiple [ruleType] modes
// i.e if component has multiple values, they can be replaced once or all depending on mode
func (rule *Rule) executePartComponentOnValues(input *ExecuteRuleInput, payloadStr, originalPayload string, ruleComponent component.Component) error {
	var fuzzedKeys []string
	preservePercentEscapes := ruleComponent.Name() == component.RequestPathComponent
	finalErr := ruleComponent.Iterate(func(key string, value interface{}) error {
		valueStr := types.ToString(value)
		if !rule.matchComponentKeyOrValue(ruleComponent, key, valueStr) {
			// ignore non-matching keys
			return nil
		}

		var evaluated, originalEvaluated string
		var err error

		evaluated, input.InteractURLs, err = rule.executeEvaluateWithOptions(input, key, valueStr, payloadStr, input.InteractURLs, preservePercentEscapes)
		if err != nil {
			return err
		}

		if input.ApplyPayloadInitialTransformation != nil {
			evaluated = input.ApplyPayloadInitialTransformation(evaluated, input.AnalyzerParams)
			originalEvaluated, _, err = rule.executeEvaluateWithOptions(input, key, valueStr, originalPayload, input.InteractURLs, preservePercentEscapes)
			if err != nil {
				return err
			}
		}

		if err := ruleComponent.SetValue(key, evaluated); err != nil {
			// gologger.Warning().Msgf("could not set value due to format restriction original(%s, %s[%T]) , new(%s,%s[%T])", key, valueStr, value, key, evaluated, evaluated)
			return nil
		}
		if rule.modeType == multipleModeType {
			fuzzedKeys = append(fuzzedKeys, key)
		}

		if rule.modeType == singleModeType {
			req, err := ruleComponent.Rebuild()
			if err != nil {
				return err
			}

			if qerr := rule.execWithInput(input, req, input.InteractURLs, ruleComponent, key, valueStr, originalEvaluated, valueStr, key, evaluated); qerr != nil {
				return qerr
			}

			err = ruleComponent.SetValue(key, valueStr) // change back to previous value for temp
			if err != nil {
				return err
			}
		}

		return nil
	})

	if finalErr != nil {
		return finalErr
	}

	// We do not support analyzers with
	// multiple payload mode.
	if rule.modeType == multipleModeType {
		req, err := ruleComponent.Rebuild()
		if err != nil {
			return err
		}

		if qerr := rule.execWithInput(input, req, input.InteractURLs, ruleComponent, "", "", "", "", "", "", fuzzedKeys...); qerr != nil {
			err = qerr
			return err
		}
	}

	return nil
}

// executePartComponentOnKV executes this rule on a given component and payload
// currently only supports single mode
func (rule *Rule) executePartComponentOnKV(input *ExecuteRuleInput, payload ValueOrKeyValue, ruleComponent component.Component) error {
	var origKey string
	var origValue interface{}
	// when we have a key-value pair, iterate over only 1 value of the component
	// multiple values (aka multiple mode) not supported for this yet
	_ = ruleComponent.Iterate(func(key string, value interface{}) error {
		if key == payload.Key {
			origKey = key
			origValue = value
		}
		return nil
	})
	// iterate over given kv instead of component ones
	return func(key, value string) error {
		var evaluated string
		var err error
		evaluated, input.InteractURLs, err = rule.executeEvaluate(input, key, "", value, input.InteractURLs)
		if err != nil {
			return err
		}
		if err := ruleComponent.SetValue(key, evaluated); err != nil {
			return err
		}
		if rule.modeType == singleModeType {
			req, err := ruleComponent.Rebuild()
			if err != nil {
				return err
			}

			if qerr := rule.execWithInput(input, req, input.InteractURLs, ruleComponent, key, value, "", "", "", "", key); qerr != nil {
				return qerr
			}

			// after building change back to original value to avoid repeating it in further requests
			if origKey != "" {
				err = ruleComponent.SetValue(origKey, types.ToString(origValue)) // change back to previous value for temp
				if err != nil {
					return err
				}
			} else {
				_ = ruleComponent.Delete(key) // change back to previous value for temp
			}
		}
		return nil
	}(payload.Key, payload.Value)
}

// execWithInput executes a rule with input via callback
func (rule *Rule) execWithInput(input *ExecuteRuleInput, httpReq *retryablehttp.Request, interactURLs []string, component component.Component, parameter, parameterValue, originalPayload, originalValue, key, value string, fuzzedKeys ...string) error {
	// If the parameter is a number, replace it with the parameter value
	// or if the parameter is empty and the parameter value is not empty
	// replace it with the parameter value
	actualParameter := parameter
	if _, err := strconv.Atoi(parameter); err == nil || (parameter == "" && parameterValue != "") {
		actualParameter = parameterValue
	}
	// If the parameter is frequent, skip it if the option is enabled.
	// Skip frequency check when parameter is empty (mode: multiple sends
	// all values at once without a specific parameter name).
	if rule.options.FuzzParamsFrequency != nil && actualParameter != "" {
		if rule.options.FuzzParamsFrequency.IsParameterFrequent(
			actualParameter,
			httpReq.String(),
			rule.options.TemplateID,
		) {
			return nil
		}
	}
	if len(fuzzedKeys) == 0 && key != "" {
		fuzzedKeys = []string{key}
	}
	request := GeneratedRequest{
		Request:         httpReq,
		InteractURLs:    interactURLs,
		DynamicValues:   input.Values,
		Component:       component,
		Parameter:       actualParameter,
		Key:             key,
		FuzzedKeys:      append([]string(nil), fuzzedKeys...),
		Value:           value,
		DecodedValue:    decodeComponentValue(component, value),
		OriginalValue:   originalValue,
		OriginalPayload: originalPayload,
	}
	if !input.Callback(request) {
		return types.ErrNoMoreRequests
	}
	return nil
}

// executeEvaluate executes evaluation of payload on a key and value and
// returns completed values to be replaced and processed
// for fuzzing.
func (rule *Rule) executeEvaluate(input *ExecuteRuleInput, key, value, payload string, interactshURLs []string) (string, []string, error) {
	return rule.executeEvaluateWithOptions(input, key, value, payload, interactshURLs, false)
}

func (rule *Rule) executeEvaluateWithOptions(input *ExecuteRuleInput, _, value, payload string, interactshURLs []string, preservePercentEscapes bool) (string, []string, error) {
	values := generators.MergeMaps(rule.options.Variables.GetAll(), map[string]interface{}{
		"value": value,
	}, rule.options.Options.Vars.AsMap(), input.Values)

	result, err := render.Render(render.Input{
		Options:      rule.options.GetOptions(),
		Text:         payload,
		Values:       values,
		Interactsh:   rule.options.Interactsh,
		InteractURLs: interactshURLs,
	})
	if err != nil {
		return payload, result.InteractURLs, err
	}

	replaced := rule.executeRuleTypes(input, value, result.Text, preservePercentEscapes)

	return replaced, result.InteractURLs, nil
}

// executeRuleTypes executes replacement for a key and value
// ex: prefix, postfix, infix, replace , replace-regex
func (rule *Rule) executeRuleTypes(_ *ExecuteRuleInput, value, replacement string, preservePercentEscapes bool) string {
	var builder strings.Builder
	if rule.ruleType == prefixRuleType || rule.ruleType == postfixRuleType || rule.ruleType == infixRuleType {
		if preservePercentEscapes {
			replacement = escapeInvalidPercentEscapes(replacement)
		}
		builder.Grow(len(value) + len(replacement))
	}
	var returnValue string

	switch rule.ruleType {
	case prefixRuleType:
		builder.WriteString(replacement)
		builder.WriteString(value)
		returnValue = builder.String()
	case postfixRuleType:
		builder.WriteString(value)
		builder.WriteString(replacement)
		returnValue = builder.String()
	case infixRuleType:
		var middleIndex int
		if preservePercentEscapes {
			middleIndex = infixSplitIndex(value)
		} else if len(value) <= 1 {
			middleIndex = len(value)
		} else {
			middleIndex = len(value) / 2
		}
		builder.WriteString(value[:middleIndex])
		builder.WriteString(replacement)
		builder.WriteString(value[middleIndex:])
		returnValue = builder.String()
	case replaceRuleType:
		returnValue = replacement
	case replaceRegexRuleType:
		if preservePercentEscapes {
			returnValue = replaceRegexPreservingPercentEscapes(rule.replaceRegex, value, replacement)
		} else {
			returnValue = rule.replaceRegex.ReplaceAllString(value, replacement)
		}
	}
	return returnValue
}

// infixSplitIndex returns the byte offset at which an infix payload should be
// inserted into value. Valid percent-encoded triplets (%XX) are treated as
// single units so infix insertion never splits an encoded sequence. When value
// contains at most one unit, len(value) is returned to preserve append behavior.
func infixSplitIndex(value string) int {
	if len(value) <= 1 {
		return len(value)
	}
	if !strings.ContainsRune(value, '%') {
		return len(value) / 2
	}
	units := 0
	for i := 0; i < len(value); i += percentUnitLen(value, i) {
		units++
	}
	if units <= 1 {
		return len(value)
	}
	target := units / 2
	i := 0
	for u := 0; u < target; u++ {
		i += percentUnitLen(value, i)
	}
	return i
}

func percentUnitLen(s string, i int) int {
	if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
		return 3
	}
	return 1
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

// escapeInvalidPercentEscapes escapes bare or incomplete '%' bytes as "%25"
// while leaving valid %XX triplets and all other bytes untouched so adjacent
// characters cannot turn a bare '%' into a %XX escape before SetValue encodes
// the segment.
func escapeInvalidPercentEscapes(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	written := 0
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if percentUnitLen(s, i) == 3 {
				i += 3
				continue
			}
			if b.Len() == 0 {
				b.Grow(len(s) + 2)
			}
			b.WriteString(s[written:i])
			b.WriteString("%25")
			i++
			written = i
			continue
		}
		i++
	}
	if b.Len() == 0 {
		return s
	}
	b.WriteString(s[written:])
	return b.String()
}

// replaceRegexPreservingPercentEscapes applies a regex replacement against the
// percent-decoded view of value while preserving %XX sequences in both
// untouched spans and backreference captures, and escaping bare or incomplete
// '%' in the replacement template and expanded output so they cannot merge with
// adjacent hex characters.
func replaceRegexPreservingPercentEscapes(re *regexp.Regexp, value, replacement string) string {
	if re == nil {
		return value
	}
	if !strings.ContainsRune(value, '%') && !strings.ContainsRune(replacement, '%') {
		return re.ReplaceAllString(value, replacement)
	}

	decodedBytes := make([]byte, 0, len(value))
	rawOffsets := make([]int, 0, len(value)+1)
	for i := 0; i < len(value); {
		rawOffsets = append(rawOffsets, i)
		if percentUnitLen(value, i) == 3 {
			decodedBytes = append(decodedBytes, unhex(value[i+1])<<4|unhex(value[i+2]))
			i += 3
			continue
		}
		decodedBytes = append(decodedBytes, value[i])
		i++
	}
	rawOffsets = append(rawOffsets, len(value))
	decoded := string(decodedBytes)

	matches := re.FindAllStringSubmatchIndex(decoded, -1)
	if len(matches) == 0 {
		return value
	}

	safeReplacement := escapeInvalidPercentEscapes(replacement)
	rawMatch := make([]int, len(matches[0]))

	var b strings.Builder
	b.Grow(len(value))
	prevEnd := 0
	for _, match := range matches {
		b.WriteString(value[rawOffsets[prevEnd]:rawOffsets[match[0]]])
		for i, idx := range match {
			if idx < 0 {
				rawMatch[i] = -1
			} else {
				rawMatch[i] = rawOffsets[idx]
			}
		}
		expanded := string(re.ExpandString(nil, safeReplacement, value, rawMatch))
		b.WriteString(escapeInvalidPercentEscapes(expanded))
		prevEnd = match[1]
	}
	b.WriteString(value[rawOffsets[prevEnd]:])
	return b.String()
}
