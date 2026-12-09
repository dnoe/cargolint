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
// NEVER use float32 or float64 anywhere in r88lint (pkg or cmd).
func TestZeroFloatArithmeticInR88Lint(t *testing.T) {
	fset := token.NewFileSet()
	modRoot := filepath.Join("..", "..")
	err := filepath.WalkDir(modRoot, func(path string, d os.DirEntry, walkErr error) error {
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
		t.Fatalf("walk module: %v", err)
	}
}

// TestR88LintZeroDepsAndBoundary enforces zero external dependencies in r88lint/go.mod
// and the strict boundary between the public OSS module and private internal packages.
func TestR88LintZeroDepsAndBoundary(t *testing.T) {
	modRoot := filepath.Join("..", "..")
	goMod, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(goMod), "require") {
		t.Fatalf("r88lint/go.mod must have zero third-party dependencies, got:\n%s", string(goMod))
	}

	err = filepath.WalkDir(modRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		text := string(src)
		if strings.Contains(text, "record88-api") || strings.Contains(text, "isomerica.net") {
			t.Errorf("internal fleet/API reference leaked into public file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk boundary check: %v", err)
	}
}
