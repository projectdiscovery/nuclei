package templates

// UnsignedSkipReason names the gate that skips a template which carries no
// signature, or is UnsignedSkipNone when no gate skips it.
type UnsignedSkipReason string

const (
	// UnsignedSkipNone means the template runs unsigned.
	UnsignedSkipNone UnsignedSkipReason = ""
	// UnsignedSkipCode means the template runs code, which executes arbitrary
	// commands on the host.
	UnsignedSkipCode UnsignedSkipReason = "code"
	// UnsignedSkipJavascript means the template runs javascript, which reaches
	// Go-backed modules through the runtime.
	UnsignedSkipJavascript UnsignedSkipReason = "javascript"
	// UnsignedSkipRequestSignature means the template signs its own requests,
	// as an AWS template does.
	UnsignedSkipRequestSignature UnsignedSkipReason = "request-signature"
)

// UnsignedSkipReason returns the gate that skips this template although it is
// not signed, or UnsignedSkipNone when the template runs.
//
// The scan applies these gates whatever -disable-unsigned-templates says, so
// the template loader, the workflow loader and -validate read the rule from
// here instead of each repeating it: a gate added to one of them alone would
// leave the others disagreeing about whether a template runs.
//
// A template that declares workflows of its own is not skipped for its code
// requests, because the scan handles those through its workflow path.
func (template *Template) UnsignedSkipReason() UnsignedSkipReason {
	if template.Verified {
		return UnsignedSkipNone
	}
	switch {
	case template.HasCodeRequest() && !template.HasWorkflows():
		return UnsignedSkipCode
	case template.IsUnsignedJavascriptTemplate():
		return UnsignedSkipJavascript
	case template.UsesRequestSignature():
		return UnsignedSkipRequestSignature
	}
	return UnsignedSkipNone
}
