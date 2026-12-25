package runner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Each reader's Name() must equal the Reader of the Result it builds: a reader's verdict is looked
// up by name (gates, canResolve), so two literals that drift apart silently lose a reader.
func TestReaderNamesMatchTheirResults(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, filepath.Join("..", "inventory"), func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	names, results := map[string]string{}, map[string]string{} // receiver type -> literal
	for _, f := range pkgs["inventory"].Files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Body == nil {
				continue
			}
			recv := types.ExprString(fn.Recv.List[0].Type)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ReturnStmt:
					if fn.Name.Name == "Name" && len(x.Results) == 1 {
						if lit, ok := x.Results[0].(*ast.BasicLit); ok {
							names[recv] = lit.Value
						}
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "newResult" && fn.Name.Name == "Read" && len(x.Args) == 1 {
						if lit, ok := x.Args[0].(*ast.BasicLit); ok {
							results[recv] = lit.Value
						}
					}
				}
				return true
			})
		}
	}
	if len(names) < 9 {
		t.Fatalf("found %d literal reader names: the scan examined too little", len(names))
	}
	for recv, n := range names {
		if results[recv] != n {
			t.Errorf("%s: Name() %s, newResult(%s)", recv, n, results[recv])
		}
	}
}
