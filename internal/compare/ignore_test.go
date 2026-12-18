package compare

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestIgnoreComparisonTracksInventorySecretsAndBrokenCopySources(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM alpine:3.20\nCOPY app.conf /etc/app.conf\n")
	write(t, root, ".dockerignore", "app.conf\n.env\n")
	write(t, root, "app.conf", "mode=production\n")
	write(t, root, ".env", "API_TOKEN=ghp_123456789012345678901234\n")
	options := scan.Options{Dockerfile: "Dockerfile", MaxFileBytes: 1 << 20, Top: 5}
	comparison, err := Ignore(root, options, "!app.conf\n!.env\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(comparison.NewlyIncluded) != 2 {
		t.Fatalf("expected two newly included files, got %#v", comparison.NewlyIncluded)
	}
	if len(comparison.NewFindings) == 0 {
		t.Fatal("expected newly exposed secret finding")
	}
	foundBroken := false
	for _, check := range comparison.NewlyBrokenCopySources {
		if check.Source == "app.conf" && check.Status == "EXCLUDED" {
			foundBroken = true
		}
	}
	if foundBroken {
		t.Fatal("COPY source should have become valid, not broken")
	}
	comparison, err = Ignore(root, options, "app.conf\n.env\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(comparison.NewlyBrokenCopySources) != 0 {
		t.Fatalf("unchanged ignore rules produced broken COPY sources: %#v", comparison.NewlyBrokenCopySources)
	}
}

func TestIgnoreComparisonDetectsNewlyBrokenCopySource(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM alpine:3.20\nCOPY config.yaml /etc/config.yaml\n")
	write(t, root, ".dockerignore", "")
	write(t, root, "config.yaml", "key: value\n")
	comparison, err := Ignore(root, scan.Options{Dockerfile: "Dockerfile", MaxFileBytes: 1 << 20}, "config.yaml\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(comparison.NewlyBrokenCopySources) != 1 || comparison.NewlyBrokenCopySources[0].Status != "EXCLUDED" {
		t.Fatalf("expected COPY source regression: %#v", comparison.NewlyBrokenCopySources)
	}
}

func TestIgnoreComparisonIsIncompleteWhenEitherScanSkipsFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, "large.txt", strings.Repeat("x", 64))
	comparison, err := Ignore(root, scan.Options{Dockerfile: "Dockerfile", MaxFileBytes: 16}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !comparison.Incomplete {
		t.Fatal("comparison must be incomplete when either scan skipped a file")
	}
	if !strings.Contains(Text(comparison), "not a complete result") || !strings.Contains(Markdown(comparison), "not a complete result") {
		t.Fatal("text and Markdown comparisons must prominently disclose incompleteness")
	}
}

func TestComparisonMarkdownEscapesUntrustedPaths(t *testing.T) {
	comparison := Comparison{NewlyIncluded: []PathChange{{Path: "file|value`\n|injected", Size: 1}}}
	output := Markdown(comparison)
	if strings.Contains(output, "\n|injected") {
		t.Fatalf("untrusted path escaped its Markdown table cell: %s", output)
	}
}

func TestComparisonRenderers(t *testing.T) {
	comparison := Comparison{SchemaVersion: "1.0", NewlyIncluded: []PathChange{{Path: "config.txt", Size: 12}}}
	if Text(comparison) == "" || Markdown(comparison) == "" {
		t.Fatal("expected non-empty text and Markdown reports")
	}
}

func write(t *testing.T, root string, name string, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestIgnoreComparisonDetectsFilesRevealedByUnprunedDirectory(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, ".dockerignore", "private/\n")
	write(t, root, "private/credentials.txt", "synthetic credential-free fixture\n")
	comparison, err := Ignore(root, scan.Options{Dockerfile: "Dockerfile", MaxFileBytes: 1 << 20}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range comparison.NewlyIncluded {
		if item.Path == "private/credentials.txt" {
			return
		}
	}
	t.Fatalf("unpruning an ignored directory must report its newly included descendants: %#v", comparison.NewlyIncluded)
}

func TestIgnoreComparisonDetectsFilesHiddenByNewlyPrunedDirectory(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, ".dockerignore", "")
	write(t, root, "private/credentials.txt", "synthetic credential-free fixture\n")
	comparison, err := Ignore(root, scan.Options{Dockerfile: "Dockerfile", MaxFileBytes: 1 << 20}, "private/\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range comparison.NewlyExcluded {
		if item.Path == "private/credentials.txt" {
			return
		}
	}
	t.Fatalf("pruning a previously included directory must report its newly excluded descendants: %#v", comparison.NewlyExcluded)
}
