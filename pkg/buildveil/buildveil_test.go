package buildveil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPublicScanAPIReturnsContextInventory(t *testing.T) {
	root := t.TempDir()
	write := func(name string, value string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Dockerfile", "FROM scratch\n")
	write(".dockerignore", "*.tmp\n")
	write("app.txt", "hello\n")
	write("skip.tmp", "ignored\n")
	result, err := Scan(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024, Top: 5})
	if err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != "1.0" || result.Summary.IncludedFiles != 3 || result.Summary.ExcludedFiles != 1 {
		t.Fatalf("unexpected public API result: %#v", result)
	}
}
