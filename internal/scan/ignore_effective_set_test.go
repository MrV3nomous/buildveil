package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	mobypatternmatcher "github.com/moby/patternmatcher"
	mobyignorefile "github.com/moby/patternmatcher/ignorefile"
)

func TestEffectiveInventoryPathSetMatchesMoby(t *testing.T) {
	root := t.TempDir()

	ignoreContents := strings.Join([]string{
		"private/",
		"!private/keep.txt",
		"cache/",
		"!cache/**/keep.txt",
		"unrelated/",
		"!elsewhere/keep.txt",
		"logs/",
		"!logs/important.log",
		"*.tmp",
	}, "\n") + "\n"

	writeFile(t, root, ".dockerignore", ignoreContents)
	writeFile(t, root, "Dockerfile", "FROM scratch\n")

	writeFile(t, root, "private/keep.txt", "keep\n")
	writeFile(t, root, "private/drop.txt", "drop\n")
	writeFile(t, root, "cache/nested/keep.txt", "keep\n")
	writeFile(t, root, "cache/drop.txt", "drop\n")
	writeFile(t, root, "unrelated/hidden.txt", "hidden\n")
	writeFile(t, root, "elsewhere/keep.txt", "keep\n")
	writeFile(t, root, "logs/important.log", "important\n")
	writeFile(t, root, "logs/other.log", "ordinary\n")
	writeFile(t, root, "scratch.tmp", "temporary\n")
	writeFile(t, root, "nested/cache.tmp", "nested temporary\n")

	referencePatterns, err := mobyignorefile.ReadAll(
		strings.NewReader(ignoreContents),
	)
	if err != nil {
		t.Fatalf("Moby ignorefile parsing failed: %v", err)
	}

	reference, err := mobypatternmatcher.New(referencePatterns)
	if err != nil {
		t.Fatalf("Moby matcher construction failed: %v", err)
	}

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("Buildveil scan failed: %v", err)
	}

	var expectedIncluded []string

	err = filepath.WalkDir(root, func(
		path string,
		entry os.DirEntry,
		walkErr error,
	) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}

		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)

		// Dockerfile and ignore-file metadata are handled separately
		// by Buildveil and are not part of this path-set comparison.
		if relative == "Dockerfile" || relative == ".dockerignore" {
			return nil
		}

		ignored, err := reference.MatchesOrParentMatches(relative)
		if err != nil {
			return err
		}

		if !ignored {
			expectedIncluded = append(expectedIncluded, relative)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walking reference filesystem fixture: %v", err)
	}

	var actualIncluded []string

	for _, entry := range result.Files {
		if entry.Metadata || !entry.Included {
			continue
		}

		name := strings.TrimSuffix(entry.Path, "/")
		actualIncluded = append(actualIncluded, name)
	}

	sort.Strings(expectedIncluded)
	sort.Strings(actualIncluded)

	if !reflect.DeepEqual(actualIncluded, expectedIncluded) {
		t.Errorf(
			"effective included path sets differ:\nBuildveil: %#v\nMoby:      %#v",
			actualIncluded,
			expectedIncluded,
		)
	}

	if result.Summary.Incomplete {
		t.Error("expected a complete inventory")
	}
}
