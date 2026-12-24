package tsgen

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// writeModule writes src as the only package of a new Go module and
// returns the module directory.
func writeModule(t *testing.T, src string) string {
	t.Helper()

	dir := t.TempDir()
	files := map[string]string{
		"go.mod":     "module example.com/tsgentest\n\ngo 1.21\n",
		"example.go": src,
	}

	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}

	return dir
}

func TestNewEntityParser(t *testing.T) {
	const src = `package example

import "strings"

// Upper returns s in upper case.
func Upper(s string) string { return strings.ToUpper(s) }
`

	p, err := NewEntityParser(writeModule(t, src))
	require.NoError(t, err)
	require.NoError(t, p.Parse())

	entities := p.GetEntities()

	names := make([]string, 0, len(entities))
	for _, e := range entities {
		names = append(names, e.Name)
	}

	require.Contains(t, names, "Upper")
}

func TestNewEntityParserPackageErrors(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{name: "syntax error", src: "package example\n\nfunc Broken( {\n\treturn 42\n}\n"},
		{name: "type error", src: "package example\n\nfunc Broken() int { return undefined }\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewEntityParser(writeModule(t, tt.src))
			require.ErrorContains(t, err, "example.go:")
		})
	}
}

func TestLoadImportedPackagesMissing(t *testing.T) {
	const src = `package example; import "example.com/tsgentest/missing"`

	file, err := parser.ParseFile(token.NewFileSet(), "example.go", src, parser.ImportsOnly)
	require.NoError(t, err)
	p := &EntityParser{
		syntax:  []*ast.File{file},
		imports: map[string]*packages.Package{},
	}

	var pkgErr packages.Error

	require.ErrorAs(t, p.loadImportedPackages(), &pkgErr)
	require.Contains(t, pkgErr.Msg, "example.com/tsgentest/missing")
}

func TestExtractParametersAndReturns(t *testing.T) {
	const src = `package example

import "context"

// BytesLike and Uint8Array mirror the javascript value aliases in pkg/js/utils.
type BytesLike = any
type Uint8Array = any

// Join joins two byte values.
func Join(ctx context.Context, a, b BytesLike) (Uint8Array, error) { return nil, nil }

// Decode decodes data with an optional encoding.
func Decode(data BytesLike, encoding ...string) (string, error) { return "", nil }

// Concat joins any number of byte values.
func Concat(ctx context.Context, parts ...BytesLike) Uint8Array { return nil }

// Race takes a slice of byte values.
func Race(ctx context.Context, payloads []BytesLike) []Uint8Array { return nil }

// Login takes grouped parameters.
func Login(host string, port int, user, pass string) bool { return true }
`
	p, err := NewEntityParser(writeModule(t, src))
	require.NoError(t, err)
	require.NoError(t, p.Parse())

	functions := map[string]Entity{}
	for _, e := range p.GetEntities() {
		functions[e.Name] = e
	}
	params := func(name string) []Parameter { return functions[name].Function.Parameters }
	bytesLike := "Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string"

	// context.Context is injected by the runtime and grouped names are all kept
	require.Equal(t, []Parameter{{Name: "a", Type: bytesLike}, {Name: "b", Type: bytesLike}}, params("Join"))
	require.Equal(t, "Uint8Array | null", functions["Join"].Function.Returns)

	// variadic parameters become rest parameters
	require.Equal(t, []Parameter{{Name: "data", Type: bytesLike}, {Name: "...encoding", Type: "string[]"}}, params("Decode"))
	require.Equal(t, []Parameter{{Name: "...parts", Type: "(" + bytesLike + ")[]"}}, params("Concat"))
	require.Equal(t, "Uint8Array", functions["Concat"].Function.Returns)

	require.Equal(t, []Parameter{{Name: "payloads", Type: "(" + bytesLike + ")[]"}}, params("Race"))
	require.Equal(t, "Uint8Array[]", functions["Race"].Function.Returns)

	require.Equal(t, []Parameter{
		{Name: "host", Type: "string"},
		{Name: "port", Type: "number"},
		{Name: "user", Type: "string"},
		{Name: "pass", Type: "string"},
	}, params("Login"))
}

func TestFilterUnboundFunctions(t *testing.T) {
	dir := t.TempDir()
	binding := `package net

func init() {
	module.Set(
		gojs.Objects{
			// Functions
			"Open":    lib_net.Open,
			"OpenTLS": lib_net.OpenTLS,

			// Objects / Classes
			"NetConn": gojs.GetClassConstructor[lib_net.NetConn](&lib_net.NetConn{}),
		},
	).Register()
}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "net.go"), []byte(binding), 0o600))
	bound, err := BoundNames(dir)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"Open": true, "OpenTLS": true, "NetConn": true}, bound)

	entities := []Entity{
		{Name: "Open", Type: "function"},
		{Name: "Dial", Type: "function"}, // exported for go callers, not bound
		{Name: "NetConn", Type: "class"},
		{Name: "Options", Type: "interface"},
	}
	var names []string
	for _, e := range FilterUnboundFunctions(entities, bound) {
		names = append(names, e.Name)
	}
	require.Equal(t, []string{"Open", "NetConn", "Options"}, names)

	// modules without bindings keep everything
	missing, err := BoundNames(filepath.Join(dir, "missing"))
	require.NoError(t, err)
	require.Len(t, FilterUnboundFunctions(entities, missing), 4)

	require.Equal(t, "number", toTsTypes("byte"))
}
