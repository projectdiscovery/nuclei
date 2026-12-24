package fuzz

import (
	"io"
	"strconv"
	"strings"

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
		if rule.matchKeyOrValue(key, types.ToString(value)) {
			foundAny = true
			return io.EOF
		}
		return nil
	})
	return foundAny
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
		if !rule.matchKeyOrValue(key, valueStr) {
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
	replacement := escapePayload(ruleComponent, key, result.Text)
	replaced := rule.executeRuleTypes(input, value, replacement, escape)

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
func (rule *Rule) executeRuleTypes(_ *ExecuteRuleInput, value, replacement string, escape func(string) string) string {
	original := func(s string) string {
		if escape == nil {
			return s
		}
		return escape(s)
	}
	var builder strings.Builder
	if rule.ruleType == prefixRuleType || rule.ruleType == postfixRuleType {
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
		if len(value) <= 1 {
			builder.WriteString(original(value))
			builder.WriteString(replacement)
			returnValue = builder.String()
		} else {
			middleIndex := len(value) / 2
			builder.WriteString(original(value[:middleIndex]))
			builder.WriteString(replacement)
			builder.WriteString(original(value[middleIndex:]))
			returnValue = builder.String()
		}
	case replaceRuleType:
		returnValue = replacement
	case replaceRegexRuleType:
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
