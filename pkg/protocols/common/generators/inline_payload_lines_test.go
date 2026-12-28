package generators

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A template writes an inline payload as a YAML block scalar, which keeps the
// newline that ends it and can hold blank lines. A payload file contributes its
// non-empty lines only, so the inline text does too: an empty element is a
// request sent with an empty payload value.
func TestLoadPayloads_InlineBlockKeepsOnlyItsLines(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{name: "trailing newline", value: "/a\n/b\n", want: []string{"/a", "/b"}},
		{name: "one line and its newline", value: "admin\n", want: []string{"admin"}},
		{name: "blank line between entries", value: "/a\n\n/b\n", want: []string{"/a", "/b"}},
		{name: "no trailing newline", value: "/a\n/b", want: []string{"/a", "/b"}},
		{name: "payload text is kept as written", value: "a b\n c \n", want: []string{"a b", " c "}},
		{name: "windows line endings", value: "/a\r\n/b\r\n", want: []string{"/a", "/b"}},
		{name: "blank windows lines", value: "/a\r\n\r\n/b\r\n", want: []string{"/a", "/b"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			g := newTestGenerator()
			out, err := g.loadPayloads(map[string]interface{}{"p": test.value}, "")
			require.NoError(t, err)
			require.Equal(t, test.want, out["p"])
		})
	}
}

// The same list in a payload file and inline gives the same payload values.
func TestLoadPayloads_InlineAndFileAgree(t *testing.T) {
	g := newTestGenerator()
	fromFile, err := g.loadPayloads(map[string]interface{}{"p": "fileA.txt"}, "")
	require.NoError(t, err)
	fromInline, err := g.loadPayloads(map[string]interface{}{"p": "one\n two\n\nthree\n"}, "")
	require.NoError(t, err)
	require.Equal(t, fromFile["p"], fromInline["p"])
}

// Text with no line at all leaves no payload to send, and a template that
// names it is refused the way an empty list is.
func TestLoadPayloads_InlineBlockWithNoLinesIsRefused(t *testing.T) {
	g := newTestGenerator()
	for _, value := range []string{"\n\n", "\r\n\r\n"} {
		_, err := g.loadPayloads(map[string]interface{}{"p": value}, "")
		require.ErrorContains(t, err, "the payload p does not contain enough elements")
	}
}

// A list entry that holds an empty string is a value the template asks to send,
// unlike the blank lines an inline block leaves behind.
func TestNew_EmptyListEntryIsSent(t *testing.T) {
	g := newTestGenerator()
	generator, err := New(map[string]interface{}{"p": []interface{}{""}}, BatteringRamAttack, "", g.catalog, "", g.options)
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Equal(t, 1, iterator.Total())
	value, ok := iterator.Value()
	require.True(t, ok)
	require.Equal(t, "", value["p"])
}

// The iterator visits the lines of the block and nothing else.
func TestNew_InlineBlockIteratorCountsItsLines(t *testing.T) {
	g := newTestGenerator()
	generator, err := New(map[string]interface{}{"p": "/a\n/b\n"}, ClusterBombAttack, "", g.catalog, "", g.options)
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Equal(t, 2, iterator.Total())

	var values []string
	for {
		value, ok := iterator.Value()
		if !ok {
			break
		}
		values = append(values, value["p"].(string))
	}
	require.Equal(t, []string{"/a", "/b"}, values)
}

// Two inline payload sets of two and three lines hold six combinations, not the
// twelve an empty element per set produces.
func TestNew_InlineBlockClusterBombCombinations(t *testing.T) {
	g := newTestGenerator()
	generator, err := New(map[string]interface{}{
		"user": "admin\nroot\n",
		"path": "/a\n/b\n/c\n",
	}, ClusterBombAttack, "", g.catalog, "", g.options)
	require.NoError(t, err)
	require.Equal(t, 6, generator.NewIterator().Total())
}
