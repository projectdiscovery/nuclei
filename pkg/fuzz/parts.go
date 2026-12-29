package fuzz

import (
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// numericParameterLimit returns the widest positive number strconv.Atoi accepts
// on this platform and the magnitude of the widest negative one. Atoi parses
// into an int, so a 32-bit build accepts a narrower range than a 64-bit one,
// and the release matrix ships 386 and arm targets as well as 64-bit ones.
func numericParameterLimit(intSize int) (maxDigits, minMagnitude string) {
	if intSize == 32 {
		return "2147483647", "2147483648"
	}
	return "9223372036854775807", "9223372036854775808"
}

// maxNumericParameterLen is the widest number written out in decimal that
// strconv.Atoi accepts here. A parameter with more digits than that after its
// leading zeros does not parse as a number, which is what Atoi would answer.
var (
	maxIntDigits, minIntMagnitude = numericParameterLimit(strconv.IntSize)
	maxNumericParameterLen        = len(maxIntDigits)
)

// isNumericParameter reports whether parameter is a number, the way
// strconv.Atoi would: an optional sign, then digits, with leading zeros
// allowed. It reads the string without allocating, so a parameter that is a
// whole request body costs no copy.
func isNumericParameter(parameter string) bool {
	digits := parameter
	if digits == "" {
		return false
	}
	negative := false
	if digits[0] == '+' || digits[0] == '-' {
		negative = digits[0] == '-'
		digits = digits[1:]
		if digits == "" {
			return false
		}
	}
	for len(digits) > 0 && digits[0] == '0' {
		digits = digits[1:]
	}
	if len(digits) > maxNumericParameterLen {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	if len(digits) == maxNumericParameterLen {
		// A number this wide only parses when it fits in an int.
		limit := maxIntDigits
		if negative {
			limit = minIntMagnitude
		}
		if digits > limit {
			return false
		}
	}
	return true
}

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
		if decoded, err := url.PathUnescape(component.EscapeInvalidPercentEscapes(value)); err == nil {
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
	finalErr := ruleComponent.Iterate(func(key string, value interface{}) error {
		valueStr := types.ToString(value)
		if !rule.matchComponentKeyOrValue(ruleComponent, key, valueStr) {
			// ignore non-matching keys
			return nil
		}

		var evaluated, originalEvaluated string
		var err error

		evaluated, input.InteractURLs, err = rule.executeEvaluateOn(input, ruleComponent, key, valueStr, payloadStr, input.InteractURLs)
		if err != nil {
			return err
		}

		if input.ApplyPayloadInitialTransformation != nil {
			evaluated = input.ApplyPayloadInitialTransformation(evaluated, input.AnalyzerParams)
			originalEvaluated, _, err = rule.executeEvaluateOn(input, ruleComponent, key, valueStr, originalPayload, input.InteractURLs)
			if err != nil {
				return err
			}
		}

		if err := setEvaluatedValue(ruleComponent, key, evaluated); err != nil {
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

			err = ruleComponent.SetValue(key, restoreComponentValue(ruleComponent, value, valueStr)) // change back to previous value for temp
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
		evaluated = escapePayload(ruleComponent, key, evaluated)
		if err := setEvaluatedValue(ruleComponent, key, evaluated); err != nil {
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
				err = ruleComponent.SetValue(origKey, restoreComponentValue(ruleComponent, origValue, types.ToString(origValue))) // change back to previous value for temp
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
	// A numeric parameter is an index into the component. The check reads the
	// digits itself instead of asking strconv.Atoi, because for a raw body the
	// parameter is the body itself and Atoi allocates a copy of a megabyte
	// string only to report that it is not a number.
	if isNumericParameter(parameter) || (parameter == "" && parameterValue != "") {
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
	return rule.executeEvaluateOn(input, nil, key, value, payload, interactshURLs)
}

// executeEvaluateOn is executeEvaluate for a value of ruleComponent. When the
// component escapes the values it decoded, the parts of value joined with the
// payload are escaped and a plain payload is escaped while markup is kept.
// A path keeps the percent-escapes of value as they are.
func (rule *Rule) executeEvaluateOn(input *ExecuteRuleInput, ruleComponent component.Component, key, value, payload string, interactshURLs []string) (string, []string, error) {
	values := generators.MergeMaps(rule.options.Variables.GetAll(), map[string]interface{}{
		"value": value,
	}, rule.options.Options.Vars.AsMap(), input.Values)

	result, err := render.Render(render.Input{
		EvalContext:  rule.options.EvalContext(),
		Text:         payload,
		Values:       values,
		Interactsh:   rule.options.Interactsh,
		InteractURLs: interactshURLs,
	})
	if err != nil {
		return payload, result.InteractURLs, err
	}

	var escape func(string) string
	if escaper, ok := ruleComponent.(component.ValueEscaper); ok {
		escape = func(s string) string { return escaper.EscapeValue(key, s) }
	}
	preservePercentEscapes := ruleComponent != nil && ruleComponent.Name() == component.RequestPathComponent
	replacement := escapePayload(ruleComponent, key, result.Text)
	replaced := rule.executeRuleTypes(input, value, replacement, preservePercentEscapes, escape)

	return replaced, result.InteractURLs, nil
}

// escapePayload escapes a plain payload for components that escape decoded
// values while keeping markup payloads as they are.
func escapePayload(ruleComponent component.Component, key, value string) string {
	if escaper, ok := ruleComponent.(component.PayloadEscaper); ok {
		return escaper.EscapePayload(key, value)
	}
	return value
}

// restoreComponentValue returns the value to set to restore a component value.
// Components that escape decoded values keep repeated elements as a slice whose
// last element is the one SetValue changes, so restore that element instead of
// the string form of the whole slice.
func restoreComponentValue(ruleComponent component.Component, value interface{}, fallback string) string {
	if _, ok := ruleComponent.(component.ValueEscaper); ok {
		if list, ok := value.([]interface{}); ok && len(list) > 0 {
			return types.ToString(list[len(list)-1])
		}
	}
	return fallback
}

// setEvaluatedValue sets a value returned by executeEvaluateOn for
// ruleComponent, which is already escaped where the component needs it.
func setEvaluatedValue(ruleComponent component.Component, key, evaluated string) error {
	if escaper, ok := ruleComponent.(component.ValueEscaper); ok {
		return escaper.SetRawValue(key, evaluated)
	}
	return ruleComponent.SetValue(key, evaluated)
}

// executeRuleTypes executes replacement for a key and value
// ex: prefix, postfix, infix, replace , replace-regex
//
// escape, when set, is applied to the parts of value kept around replacement.
// preservePercentEscapes keeps the %XX escapes of a path value intact.
func (rule *Rule) executeRuleTypes(_ *ExecuteRuleInput, value, replacement string, preservePercentEscapes bool, escape func(string) string) string {
	original := func(s string) string {
		if escape == nil {
			return s
		}
		return escape(s)
	}
	var builder strings.Builder
	if rule.ruleType == prefixRuleType || rule.ruleType == postfixRuleType || rule.ruleType == infixRuleType {
		if preservePercentEscapes {
			replacement = component.EscapeInvalidPercentEscapes(replacement)
		}
		builder.Grow(len(value) + len(replacement))
	}
	var returnValue string

	switch rule.ruleType {
	case prefixRuleType:
		builder.WriteString(replacement)
		builder.WriteString(original(value))
		returnValue = builder.String()
	case postfixRuleType:
		builder.WriteString(original(value))
		builder.WriteString(replacement)
		returnValue = builder.String()
	case infixRuleType:
		var middleIndex int
		if preservePercentEscapes {
			middleIndex = infixSplitIndex(value)
		} else {
			middleIndex = middleRuneOffset(value)
		}
		builder.WriteString(original(value[:middleIndex]))
		builder.WriteString(replacement)
		builder.WriteString(original(value[middleIndex:]))
		returnValue = builder.String()
	case replaceRuleType:
		returnValue = replacement
	case replaceRegexRuleType:
		if preservePercentEscapes {
			returnValue = replaceRegexPreservingPercentEscapes(rule.replaceRegex, value, replacement)
			break
		}
		if escape == nil {
			returnValue = rule.replaceRegex.ReplaceAllString(value, replacement)
			break
		}
		var replaced []byte
		last := 0
		for _, match := range rule.replaceRegex.FindAllStringSubmatchIndex(value, -1) {
			replaced = append(replaced, escape(value[last:match[0]])...)
			// expand against the escaped groups so captured original text is
			// escaped while the replacement itself is kept as it is
			var groups strings.Builder
			groupMatch := make([]int, len(match))
			for i := 0; i < len(match); i += 2 {
				if match[i] < 0 {
					groupMatch[i], groupMatch[i+1] = -1, -1
					continue
				}
				groupMatch[i] = groups.Len()
				groups.WriteString(escape(value[match[i]:match[i+1]]))
				groupMatch[i+1] = groups.Len()
			}
			replaced = rule.replaceRegex.ExpandString(replaced, replacement, groups.String(), groupMatch)
			last = match[1]
		}
		returnValue = string(append(replaced, escape(value[last:])...))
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
	if component.IsValidPercentEscape(s, i) {
		return 3
	}
	return 1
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

	safeReplacement := component.EscapeInvalidPercentEscapes(replacement)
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
		b.WriteString(component.EscapeInvalidPercentEscapes(expanded))
		prevEnd = match[1]
	}
	b.WriteString(value[rawOffsets[prevEnd]:])
	return b.String()
}

// middleRuneOffset returns the byte offset of the middle rune of value, so a
// value split there keeps every rune whole. A middle taken in bytes cuts a
// multi-byte rune in half, which sends invalid UTF-8 in the request and prints
// a mangled value in the output.
func middleRuneOffset(value string) int {
	middle := utf8.RuneCountInString(value) / 2
	if middle == 0 {
		// A single rune has no middle to split at. Returning the end of the value
		// puts the payload after it, which is where the ASCII guard sends "a".
		return len(value)
	}
	index := 0
	for offset := range value {
		if index == middle {
			return offset
		}
		index++
	}
	return len(value)
}
