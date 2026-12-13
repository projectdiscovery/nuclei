package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The memoizer is one process-wide cache shared by every js lib, and several
// libs export a function of the same name with the same arguments (connect
// with host, port and credentials in postgres, mssql, mysql and more). A key
// built from the bare function name made those calls answer each other.
func TestGeneratedMemoKeysAreScopedByPackage(t *testing.T) {
	seen := map[string]string{}
	count := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "pkg", "js", "libs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "memo.") || !strings.HasSuffix(d.Name(), ".go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "MemoKey" || len(call.Args) == 0 {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s: MemoKey name is not a string literal", path)
				return true
			}
			name, _ := strconv.Unquote(lit.Value)
			count++
			if !strings.HasPrefix(name, file.Name.Name+".") {
				t.Errorf("%s: key %q is not scoped by package %q", path, name, file.Name.Name)
			}
			if other, dup := seen[name]; dup {
				t.Errorf("%s: key %q is also used in %s", path, name, other)
			}
			seen[name] = path
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("found no generated memoized functions")
	}
}
