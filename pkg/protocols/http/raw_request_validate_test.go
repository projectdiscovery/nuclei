package http

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/stretchr/testify/require"
)

// A raw request that the sender rejects is a template bug the author can only
// see at scan time today: the request fails with a transport error and the
// finding is lost. Validation names the line instead.
func TestValidateRawRequestShapes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "header name with a space before the colon",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nX-Probe : v\n",
			want: `header name "X-Probe " has trailing whitespace`,
		},
		{
			name: "header name with an inner space",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nX Probe: v\n",
			want: `header name "X Probe" contains`,
		},
		{
			name: "body that starts without a blank line",
			raw:  "PUT /x HTTP/1.1\nHost: {{Hostname}}\nContent-Type: application/json\n{\n\"a\":1\n}",
			want: "",
		},
		{
			name: "host set twice is a valid probe",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nHost: other.example\n",
			want: "",
		},
		{
			name: "indented header line from a YAML block is fine",
			raw:  "GET / HTTP/1.1\n\t\t\tHost: {{Hostname}}\n\t\t\tX-Probe: v\n",
			want: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := &Request{ID: "raw-validate", Raw: []string{test.raw}}
			err := request.validate()
			if test.want == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), test.want)
		})
	}
}

func TestValidateRawRequestAcceptsValidShapes(t *testing.T) {
	valid := []string{
		"GET / HTTP/1.1\nHost: {{Hostname}}\n",
		"POST /a?b=c HTTP/1.1\nHost: {{Hostname}}\nContent-Type: application/json\n\n{\"a\":1}",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n@tls-sni: example.com\nUser-Agent: nuclei\n",
		"GET /x HTTP/1.1\r\nHost: {{Hostname}}\r\nAccept: */*\r\n\r\n",
		"@once\nGET /y HTTP/1.1\nHost: {{Hostname}}\n",
	}
	for _, raw := range valid {
		request := &Request{ID: "raw-validate", Raw: []string{raw}}
		require.NoError(t, request.validate(), "raw request should validate: %q", raw)
	}
}

// The raw request is rendered before it is parsed, so a header name or a whole
// header line the author wrote as a placeholder is not a syntax error: the
// sender sees the rendered text, and checking the unrendered one would reject a
// template that works today.
func TestValidateRawRequestLeavesPlaceholdersToTheRenderer(t *testing.T) {
	valid := []string{
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{Header}}: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{HeaderLine}}\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-{{suffix}}: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n§line§\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-Probe: {{value}}\n",
		// The shapes reported on the PR: a name built from a variable, a
		// placeholder that is only part of a name, and a whole-line variable.
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{str}}: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{header}}: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{headers}}: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{escape}}Host: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n{{Hostname}}\n",
		// The renderer leaves a marker it cannot resolve as written, so an
		// unmatched marker in a value is literal text the sender carries.
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-Test: literal {{\n\n",
		// A constant key may contain an apostrophe, which is valid Go template
		// syntax and resolves from the template constants.
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-Test: {{odd'key}}\n",
	}
	for _, raw := range valid {
		request := &Request{ID: "raw-validate", Raw: []string{raw}}
		require.NoError(t, request.validate(), "raw request should validate: %q", raw)
	}

	// A literal defect next to a placeholder is still reported.
	literal := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX Probe: {{value}}\n"}}
	err := literal.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `header name "X Probe" contains`)

	// A whole-line placeholder renders to a header line, and it can also render
	// to a blank line, which ends the header block and makes what follows body.
	// The value is only known to the builder, so the lines after it are left to
	// the rendered request instead of being rejected as literal headers.
	afterPlaceholder := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\n{{HeaderLine}}\nX Probe: body\n"}}
	require.NoError(t, afterPlaceholder.validate())

	// An expression can span source lines: the renderer searches the whole
	// request for spans and the parser accepts a newline inside one, so the two
	// lines render to a single valid header line.
	multiline := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\n{{concat(\n\"X-Test\", \": v\")}}\n"}}
	require.NoError(t, multiline.validate())

	// A marker that opens on a header line and closes on a later one is the same
	// thing, so a header written after it is still a header once rendered.
	multilineThenHeader := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\n{{concat(\n\"X-Test\", \": v\")}}\nX-Probe: v\n"}}
	require.NoError(t, multilineThenHeader.validate())

	// A colon inside a complete placeholder belongs to the expression, not to
	// the header name.
	colonInPlaceholder := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\n{{concat(\"a:b\", \"c\")}}: v\n"}}
	require.NoError(t, colonInPlaceholder.validate())

	// A marker that never closes cannot be rendered, so the sender would drop the
	// request; that is reported instead of being taken for a placeholder.
	unclosed := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-{{oops: v\n"}}
	err = unclosed.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "is never closed")

	// A quoted closing marker inside a multiline expression must not close the span early.
	quotedClose := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\n{{concat(\n\"X-Test\", \": }}\",\n\"x:\", \" v\")}}\n"}}
	require.NoError(t, quotedClose.validate())

	// A multiline expression in a header value must not stop validation of subsequent headers.
	multilineValueThenBadHeader := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{concat(\n\"v\", \"\")}}\nX Probe: v\n"}}
	err = multilineValueThenBadHeader.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `header name "X Probe" contains`)
}

// An unsafe request is sent by the rawhttp engine exactly as written, so a
// header a normal client would reject is allowed there on purpose. The same
// raw request on a safe request is still rejected at compile time.
func TestValidateRawRequestSkipsStrictChecksWhenUnsafe(t *testing.T) {
	raws := []string{
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX Probe: v\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-Probe : v\n",
	}
	for _, raw := range raws {
		safe := &Request{ID: "raw-validate", Raw: []string{raw}}
		require.Error(t, safe.validate(), "safe request should be rejected: %q", raw)
		unsafeRequest := &Request{ID: "raw-validate", Raw: []string{raw}, Unsafe: true}
		require.NoError(t, unsafeRequest.validate(), "unsafe request should be accepted: %q", raw)
	}
}

// An unmatched marker in a header value is left as written by the renderer, so
// it is literal text rather than a broken placeholder. The headers after it are
// still checked, and the same marker in a header name is still reported.
func TestValidateRawRequestUnmatchedValueMarkerIsLiteral(t *testing.T) {
	vals := map[string]interface{}{"Hostname": "example.com", "odd'key": "ok"}
	require.Equal(t, "X-Test: literal {{", replacer.Replace("X-Test: literal {{", vals))
	require.Equal(t, "X-Test: ok", replacer.Replace("X-Test: {{odd'key}}", vals))

	literalThenBadHeader := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-Test: literal {{\nX Probe: v\n"}}
	err := literalThenBadHeader.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `header name "X Probe" contains`)

	unmatchedInName := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-{{oops: v\n\n"}}
	err = unmatchedInName.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "is never closed")
}

// Each unmatched value marker is literal, and every one of them can swallow the
// lines after it while it is still open. Each marker must be resolved before the
// headers after it are checked, so a bad header name behind two of them is still
// reported.
func TestValidateRawRequestUnmatchedValueMarkersChain(t *testing.T) {
	chained := []string{
		"GET / HTTP/1.1\nX-A: {{a}\nX-B: {{b}\nX C: 1\n\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{a}\nX-B: {{b}\nX C: 1\n",
		"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{a}\nX-B: {{b}\nX-C: {{c}\nX D: 1\n\n",
	}
	for _, raw := range chained {
		request := &Request{ID: "raw-validate", Raw: []string{raw}}
		err := request.validate()
		require.Error(t, err, "raw request should be rejected: %q", raw)
		require.Contains(t, err.Error(), `contains a character that cannot appear in a header name`, "raw request: %q", raw)
	}

	// The same chain with valid headers after the markers still validates.
	clean := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{a}\nX-B: {{b}\nX-C: v\n\n"}}
	require.NoError(t, clean.validate())
}

// A multiline expression that closes on a continuation line can be followed on
// that same line by a new marker that never closes. That marker is literal and
// is reported on its own line, not on the line where the expression opened.
func TestValidateRawRequestMarkerAfterMultilineClose(t *testing.T) {
	literal := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{concat(\n\"v\", \"\")}} {{b}\n\n"}}
	require.NoError(t, literal.validate())

	// The literal marker does not stop the headers after it from being checked.
	badAfter := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{concat(\n\"v\", \"\")}} {{b}\nX C: 1\n\n"}}
	err := badAfter.validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `header name "X C" contains`)

	// A second literal marker on a later continuation-opened line is also literal.
	chained := &Request{ID: "raw-validate", Raw: []string{"GET / HTTP/1.1\nHost: {{Hostname}}\nX-A: {{concat(\n\"v\", \"\")}} {{b}\nX-C: {{c}\n\n"}}
	require.NoError(t, chained.validate())
}
