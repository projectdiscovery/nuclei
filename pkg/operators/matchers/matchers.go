package matchers

import (
	"regexp"
	"strings"

	"github.com/projectdiscovery/govaluate"
)

// Matcher is used to match a part in the output from a protocol.
type Matcher struct {
	// description: |
	//   Type is the type of the matcher.
	Type MatcherTypeHolder `yaml:"type" json:"type" jsonschema:"title=type of matcher,description=Type of the matcher,enum=status,enum=size,enum=word,enum=regex,enum=binary,enum=dsl,enum=xpath,enum=error"`
	// description: |
	//   Condition is the optional condition between two matcher variables. By default,
	//   the condition is assumed to be OR.
	// values:
	//   - "and"
	//   - "or"
	Condition string `yaml:"condition,omitempty" json:"condition,omitempty" jsonschema:"title=condition between matcher variables,description=Condition between the matcher variables,enum=and,enum=or"`

	// description: |
	//   Part is the part of the request response to match data from.
	//
	//   Each protocol exposes a lot of different parts which are well
	//   documented in docs for each request type.
	// examples:
	//   - value: "\"body\""
	//   - value: "\"raw\""
	Part string `yaml:"part,omitempty" json:"part,omitempty" jsonschema:"title=part of response to match,description=Part of response to match data from"`

	// description: |
	//   Negative specifies if the match should be reversed
	//   It will only match if the condition is not true.
	Negative bool `yaml:"negative,omitempty" json:"negative,omitempty" jsonschema:"title=negative specifies if match reversed,description=Negative specifies if the match should be reversed. It will only match if the condition is not true"`

	// description: |
	//   Name of the matcher. Name should be lowercase and must not contain
	//   spaces or underscores (_).
	// examples:
	//   - value: "\"cookie-matcher\""
	Name string `yaml:"name,omitempty" json:"name,omitempty" jsonschema:"title=name of the matcher,description=Name of the matcher"`
	// description: |
	//   Status are the acceptable status codes for the response.
	// examples:
	//   - value: >
	//       []int{200, 302}
	Status []int `yaml:"status,omitempty" json:"status,omitempty" jsonschema:"title=status to match,description=Status to match for the response"`
	// description: |
	//   Size is the acceptable size for the response
	// examples:
	//   - value: >
	//       []int{3029, 2042}
	Size []int `yaml:"size,omitempty" json:"size,omitempty" jsonschema:"title=acceptable size for response,description=Size is the acceptable size for the response"`
	// description: |
	//   Words contains word patterns required to be present in the response part.
	// examples:
	//   - name: Match for Outlook mail protection domain
	//     value: >
	//       []string{"mail.protection.outlook.com"}
	//   - name: Match for application/json in response headers
	//     value: >
	//       []string{"application/json"}
	Words []string `yaml:"words,omitempty" json:"words,omitempty" jsonschema:"title=words to match in response,description= Words contains word patterns required to be present in the response part"`
	// description: |
	//   Regex contains Regular Expression patterns required to be present in the response part.
	// examples:
	//   - name: Match for Linkerd Service via Regex
	//     value: >
	//       []string{`(?mi)^Via\\s*?:.*?linkerd.*$`}
	//   - name: Match for Open Redirect via Location header
	//     value: >
	//       []string{`(?m)^(?:Location\\s*?:\\s*?)(?:https?://|//)?(?:[a-zA-Z0-9\\-_\\.@]*)example\\.com.*$`}
	Regex []string `yaml:"regex,omitempty" json:"regex,omitempty" jsonschema:"title=regex to match in response,description=Regex contains regex patterns required to be present in the response part"`
	// description: |
	//   Binary are the binary patterns required to be present in the response part.
	// examples:
	//   - name: Match for Springboot Heapdump Actuator "JAVA PROFILE", "HPROF", "Gunzip magic byte"
	//     value: >
	//       []string{"4a4156412050524f46494c45", "4850524f46", "1f8b080000000000"}
	//   - name: Match for 7zip files
	//     value: >
	//       []string{"377ABCAF271C"}
	Binary []string `yaml:"binary,omitempty" json:"binary,omitempty" jsonschema:"title=binary patterns to match in response,description=Binary are the binary patterns required to be present in the response part"`
	// description: |
	//   DSL are the dsl expressions that will be evaluated as part of nuclei matching rules.
	//   A list of these helper functions are available [here](https://nuclei.projectdiscovery.io/templating-guide/helper-functions/).
	// examples:
	//   - name: DSL Matcher for package.json file
	//     value: >
	//       []string{"contains(body, 'packages') && contains(tolower(all_headers), 'application/octet-stream') && status_code == 200"}
	//   - name: DSL Matcher for missing strict transport security header
	//     value: >
	//       []string{"!contains(tolower(all_headers), ''strict-transport-security'')"}
	DSL []string `yaml:"dsl,omitempty" json:"dsl,omitempty" jsonschema:"title=dsl expressions to match in response,description=DSL are the dsl expressions that will be evaluated as part of nuclei matching rules"`
	// description: |
	//   XPath are the xpath queries expressions that will be evaluated against the response part.
	// examples:
	//   - name: XPath Matcher to check a title
	//     value: >
	//       []string{"/html/head/title[contains(text(), 'How to Find XPath')]"}
	//   - name: XPath Matcher for finding links with target="_blank"
	//     value: >
	//       []string{"//a[@target=\"_blank\"]"}
	XPath []string `yaml:"xpath,omitempty" json:"xpath,omitempty" jsonschema:"title=xpath queries to match in response,description=xpath are the XPath queries that will be evaluated against the response part of nuclei matching rules"`
	// description: |
	//   Errors are patterns matched against a failed request (no successful response).
	//
	//   Reserved kinds (matched via error classification): timeout, connection, connect, any, *.
	//   Any other value is treated as a substring of the error message.
	//   When empty, any request error matches.
	// examples:
	//   - name: Match request timeouts by kind
	//     value: >
	//       []string{"timeout"}
	//   - name: Match a substring in the error message
	//     value: >
	//       []string{"connection refused"}
	Errors []string `yaml:"errors,omitempty" json:"errors,omitempty" jsonschema:"title=error patterns to match,description=Error kinds (timeout, connection, connect, any, *) or substrings of the error message"`
	// description: |
	//   Offset is an optional byte index where the matcher must match.
	//   When set, word/binary values must appear exactly at this offset, and
	//   regex matches must start at this offset. When omitted, matching uses
	//   the default anywhere-in-corpus behavior.
	// examples:
	//   - name: Match MZ magic at start of file
	//     value: "0"
	Offset *int `yaml:"offset,omitempty" json:"offset,omitempty" jsonschema:"title=byte offset to match at,description=Optional byte offset where the matcher must match"`
	// description: |
	//   Prompt is the natural-language question for an llm matcher. The model
	//   judges the selected response part and returns a verdict; the matcher
	//   fires when the verdict equals Expect with at least MinConfidence.
	//
	//   {{...}} placeholders are interpolated from the template variables,
	//   -var and target. Response derived values are not interpolated, since
	//   the response is attacker controlled.
	// examples:
	//   - value: "\"Is this a working admin login form rather than a marketing page?\""
	Prompt string `yaml:"prompt,omitempty" json:"prompt,omitempty" jsonschema:"title=llm prompt,description=Natural language question the model answers about the response part; supports {{...}} interpolation of variables and target values"`
	// description: |
	//   Expect is the verdict that counts as a match for an llm matcher.
	//   Defaults to "yes".
	Expect string `yaml:"expect,omitempty" json:"expect,omitempty" jsonschema:"title=expected llm verdict,description=Verdict that counts as a match; defaults to yes"`
	// description: |
	//   Options restricts the model to a fixed set of verdicts for an llm
	//   matcher. Defaults to yes/no.
	Options []string `yaml:"options,omitempty" json:"options,omitempty" jsonschema:"title=allowed llm verdicts,description=Fixed set of verdicts the model may return; defaults to yes and no"`
	// description: |
	//   MinConfidence is the minimum confidence (0-1) an llm verdict needs to
	//   count as a match. Defaults to 0.5. Set it to 0 to accept any stated
	//   confidence. A verdict that states no confidence never matches.
	MinConfidence *float64 `yaml:"min-confidence,omitempty" json:"min-confidence,omitempty" jsonschema:"title=minimum llm confidence,description=Minimum confidence between 0 and 1 for an llm verdict to match"`
	// description: |
	// description: |
	//   Inputs compares several responses instead of a single part, for
	//   checks that are about the difference between responses (blind
	//   boolean injection, user enumeration, IDOR). Each entry is resolved
	//   against the runtime values, so {{body_1}} and {{body_2}} work with
	//   req-condition, and each response is framed separately for the model.
	//   Part is ignored when Inputs is set.
	// examples:
	//   - value: "[]string{\"{{body_1}}\", \"{{body_2}}\"}"
	Inputs []string `yaml:"inputs,omitempty" json:"inputs,omitempty" jsonschema:"title=llm inputs to compare,description=Responses to compare instead of a single part; each entry supports {{...}} interpolation"`

	//   MaxInputTokens caps how much of the response part is sent to the model
	//   for an llm matcher, as an approximate token count.
	MaxInputTokens int `yaml:"max-input-tokens,omitempty" json:"max-input-tokens,omitempty" jsonschema:"title=max llm input tokens,description=Approximate cap on response tokens sent to the model"`
	// description: |
	//   AllowSole permits an llm matcher to be the only matcher on a high or
	//   critical template. Without it such a template is rejected, so a model is
	//   never the sole arbiter of a severe finding by accident.
	AllowSole bool `yaml:"allow-sole,omitempty" json:"allow-sole,omitempty" jsonschema:"title=allow llm as sole matcher,description=Permit an llm matcher to be the only matcher on a high or critical template"`

	// description: |
	//   Encoding specifies the encoding for the words field if any.
	// values:
	//   - "hex"
	Encoding string `yaml:"encoding,omitempty" json:"encoding,omitempty" jsonschema:"title=encoding for word field,description=Optional encoding for the word fields,enum=hex"`
	// description: |
	//   CaseInsensitive enables case-insensitive matches. Default is false.
	// values:
	//   - false
	//   - true
	CaseInsensitive bool `yaml:"case-insensitive,omitempty" json:"case-insensitive,omitempty" jsonschema:"title=use case insensitive match,description=use case insensitive match"`
	// description: |
	//   MatchAll enables matching for all matcher values. Default is false.
	// values:
	//   - false
	//   - true
	MatchAll bool `yaml:"match-all,omitempty" json:"match-all,omitempty" jsonschema:"title=match all values,description=match all matcher values ignoring condition"`
	// description: |
	//  Internal when true hides the matcher from output. Default is false.
	// It is meant to be used in multiprotocol / flow templates to create internal matcher condition without printing it in output.
	// or other similar use cases.
	// values:
	//   - false
	//   - true
	Internal bool `yaml:"internal,omitempty" json:"internal,omitempty" jsonschema:"title=hide matcher from output,description=hide matcher from output"`

	// cached data for the compiled matcher
	condition     ConditionType // todo: this field should be the one used for overridden marshal ops
	matcherType   MatcherType
	binaryDecoded []string
	regexCompiled []*regexp.Regexp
	// offsetRegexCompiled holds the anchored variant of each regex used when
	// Offset is set, in the same order as regexCompiled
	offsetRegexCompiled []*regexp.Regexp
	dslCompiled         []*govaluate.EvaluableExpression
	llmClient           LLMClient
	llmAuditKey         string
}

// ConditionType is the type of condition for matcher
type ConditionType int

const (
	// ANDCondition matches responses with AND condition in arguments.
	ANDCondition ConditionType = iota + 1
	// ORCondition matches responses with AND condition in arguments.
	ORCondition
)

// ConditionTypes is a table for conversion of condition type from string.
var ConditionTypes = map[string]ConditionType{
	"and": ANDCondition,
	"or":  ORCondition,
}

// Result reverts the results of the match if the matcher is of type negative.
func (matcher *Matcher) Result(data bool) bool {
	if matcher.Negative {
		return !data
	}
	return data
}

// ResultWithMatchedSnippet returns true and the matched snippet, or false and an empty string
func (matcher *Matcher) ResultWithMatchedSnippet(data bool, matchedSnippet []string) (bool, []string) {
	if matcher.Negative {
		return !data, []string{}
	}
	return data, matchedSnippet
}

// NeedsResponse returns true if the matcher reads the full response.
func (matcher *Matcher) NeedsResponse() bool {
	if matcher == nil {
		return false
	}
	if IsResponseVar(matcher.Part) {
		return true
	}
	for _, expr := range matcher.dslCompiled {
		for _, v := range expr.Vars() {
			if IsResponseVar(v) {
				return true
			}
		}
	}
	return MentionsResponse(matcher.DSL, matcher.Words, matcher.Regex)
}

// IsResponseVar reports whether name is the full response or a numbered copy of it.
func IsResponseVar(name string) bool {
	name = strings.ToLower(name)
	return name == "response" || strings.HasPrefix(name, "response_")
}

// MentionsResponse reports whether any value refers to the response by name,
// either as a DSL variable or as a {{response}} placeholder.
func MentionsResponse(values ...[]string) bool {
	for _, list := range values {
		for _, value := range list {
			if strings.Contains(strings.ToLower(value), "response") {
				return true
			}
		}
	}
	return false
}
