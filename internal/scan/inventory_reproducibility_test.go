package scan

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestInventoryJSONIsReproducibleForUnchangedContext(t *testing.T) {
	root := t.TempDir()

	fixtures := map[string]string{
		"Dockerfile":        "FROM scratch\nCOPY app/main.go /main.go\n",
		".dockerignore":     "private/\n*.tmp\n",
		"README.md":         "Buildveil reproducibility fixture\n",
		"app/main.go":       "package main\n",
		"private/token.env": "TOKEN=fixture-secret\n",
		"cache.tmp":         "temporary file\n",
	}

	for path, content := range fixtures {
		writeFile(t, root, path, content)
	}

	options := Options{
		Root:            root,
		Dockerfile:      "Dockerfile",
		MaxFileBytes:    4096,
		IncludeExcluded: true,
	}

	first, err := Run(options)
	if err != nil {
		t.Fatalf("first scan failed: %v", err)
	}

	second, err := Run(options)
	if err != nil {
		t.Fatalf("second scan failed: %v", err)
	}

	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal first inventory: %v", err)
	}

	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatalf("marshal second inventory: %v", err)
	}

	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("unchanged context produced different JSON inventories")
	}

	if first.Summary.Incomplete || second.Summary.Incomplete {
		t.Fatal("expected both inventories to be complete")
	}
}
