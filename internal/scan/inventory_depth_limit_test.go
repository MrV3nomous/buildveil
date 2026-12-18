package scan

import "testing"

func TestDirectoryDepthLimitBoundary(t *testing.T) {
	optionsFor := func(root string) Options {
		return Options{
			Root:         root,
			ContextOnly:  true,
			MaxFileBytes: 4096,
		}
	}

	t.Run("exact depth is accepted", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "one/two/leaf.txt", "ordinary content\n")

		result, err := runWithScanLimits(optionsFor(root), maxInventoryEntries, 2)
		if err != nil {
			t.Fatalf("scan at exact directory depth failed: %v", err)
		}

		if result.Summary.Incomplete {
			t.Error("scan exactly at the directory depth limit must remain complete")
		}
		if result.Summary.ContextLimitExceeded {
			t.Error("scan exactly at the directory depth limit must not exceed a resource limit")
		}

		foundLeaf := false
		for _, entry := range result.Files {
			if entry.Path == "one/two/leaf.txt" {
				foundLeaf = true
				break
			}
		}
		if !foundLeaf {
			t.Fatal("file at the exact permitted directory depth is missing from inventory")
		}
	})

	t.Run("first depth beyond limit fails closed", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "one/two/three/leaf.txt", "ordinary content\n")

		result, err := runWithScanLimits(optionsFor(root), maxInventoryEntries, 2)
		if err == nil {
			t.Fatal("expected directory deeper than the configured limit to fail")
		}

		expected := "build context exceeds the maximum directory nesting depth of 2"
		if err.Error() != expected {
			t.Errorf("error = %q, want %q", err, expected)
		}

		if len(result.Files) != 0 {
			t.Errorf("failed depth-limited scan returned a partial inventory: %#v", result.Files)
		}
	})
}
