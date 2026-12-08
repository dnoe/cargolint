package audit_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestZeroFloatArithmeticInR88Lint enforces Core Architectural Invariant #1:
// NEVER use float32 or float64 anywhere in r88lint/pkg/...
func TestZeroFloatArithmeticInR88Lint(t *testing.T) {
	fset := token.NewFileSet()
	pkgRoot := filepath.Join("..", "..", "pkg")
	err := filepath.WalkDir(pkgRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if id.Name == "float32" || id.Name == "float64" {
					pos := fset.Position(id.Pos())
					t.Errorf("forbidden floating-point type %s in %s:%d", id.Name, pos.Filename, pos.Line)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg: %v", err)
	}
}
