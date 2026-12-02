package sandboxtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProductionNeverImportsLocalRunner: the parrier binary must not be able to
// run commands on the host. Any non-test Go file under cmd/ or internal/ that
// imports this package is a regression.
func TestProductionNeverImportsLocalRunner(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	const forbidden = "internal/sandbox/sandboxtest"
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "parrier_runs", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if !strings.HasPrefix(rel, "cmd"+string(filepath.Separator)) && !strings.HasPrefix(rel, "internal"+string(filepath.Separator)) {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), forbidden) {
			t.Errorf("%s imports the test-only local runner", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
