package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkRunFiveHundredFiles(b *testing.B) {
	root := b.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0600); err != nil {
		b.Fatal(err)
	}
	for index := 0; index < 500; index++ {
		name := filepath.Join(root, fmt.Sprintf("file-%04d.txt", index))
		if err := os.WriteFile(name, []byte("ordinary application configuration content\n"), 0600); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 4 << 20}); err != nil {
			b.Fatal(err)
		}
	}
}
