package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDockerfileSpecificIgnorePrecedenceIsIsolatedPerDockerfile(t *testing.T) {
	root := t.TempDir()

	writeFile(t, root, ".dockerignore",
		"app/root-only.txt\napp/shared.txt\n")

	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, "docker/build.Dockerfile", "FROM scratch\n")
	writeFile(t, root, "docker/lint.Dockerfile", "FROM scratch\n")

	writeFile(t, root, "docker/build.Dockerfile.dockerignore",
		"app/build-only.txt\napp/shared.txt\n")
	writeFile(t, root, "docker/lint.Dockerfile.dockerignore",
		"app/lint-only.txt\napp/shared.txt\n")

	writeFile(t, root, "app/root-only.txt", "root rule\n")
	writeFile(t, root, "app/build-only.txt", "build rule\n")
	writeFile(t, root, "app/lint-only.txt", "lint rule\n")
	writeFile(t, root, "app/shared.txt", "shared rule\n")

	cases := []struct {
		name       string
		dockerfile string
		ignoreFile string
		included   map[string]bool
	}{
		{
			name:       "root Dockerfile falls back to root ignore file",
			dockerfile: "Dockerfile",
			ignoreFile: ".dockerignore",
			included: map[string]bool{
				"app/root-only.txt":  false,
				"app/build-only.txt": true,
				"app/lint-only.txt":  true,
				"app/shared.txt":     false,
			},
		},
		{
			name:       "build Dockerfile uses its own ignore file",
			dockerfile: "docker/build.Dockerfile",
			ignoreFile: "docker/build.Dockerfile.dockerignore",
			included: map[string]bool{
				"app/root-only.txt":  true,
				"app/build-only.txt": false,
				"app/lint-only.txt":  true,
				"app/shared.txt":     false,
			},
		},
		{
			name:       "lint Dockerfile uses its own ignore file",
			dockerfile: "docker/lint.Dockerfile",
			ignoreFile: "docker/lint.Dockerfile.dockerignore",
			included: map[string]bool{
				"app/root-only.txt":  true,
				"app/build-only.txt": true,
				"app/lint-only.txt":  false,
				"app/shared.txt":     false,
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			result, err := Run(Options{
				Root:         root,
				Dockerfile:   tc.dockerfile,
				MaxFileBytes: 4096,
			})
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}

			if result.IgnoreFile != tc.ignoreFile {
				t.Fatalf("selected ignore file = %q, want %q",
					result.IgnoreFile, tc.ignoreFile)
			}

			for path, wantIncluded := range tc.included {
				assertIgnorePrecedenceIncluded(t, result, path, wantIncluded)
			}
		})
	}
}

func TestDockerfileSpecificIgnoreMetadataSurvivesIgnoredParent(t *testing.T) {
	root := t.TempDir()

	writeFile(t, root, ".dockerignore", "app.txt\n")
	writeFile(t, root, "docker/build.Dockerfile", "FROM scratch\n")
	writeFile(t, root, "docker/build.Dockerfile.dockerignore", "docker/\n")
	writeFile(t, root, "app.txt", "must remain included\n")

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "docker/build.Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	if result.IgnoreFile != "docker/build.Dockerfile.dockerignore" {
		t.Fatalf("selected ignore file = %q", result.IgnoreFile)
	}

	directoryFound := false
	for _, entry := range result.Files {
		switch entry.Path {
		case "docker/":
			directoryFound = true
			if entry.Included {
				t.Error("docker directory should be excluded by the active ignore rules")
			}
		case "docker/build.Dockerfile":
			if !entry.Metadata || !entry.Included {
				t.Errorf("selected Dockerfile must remain included metadata: %#v", entry)
			}
		case "docker/build.Dockerfile.dockerignore":
			if !entry.Metadata || !entry.Included {
				t.Errorf("selected ignore file must remain included metadata: %#v", entry)
			}
		}
	}

	if !directoryFound {
		t.Fatal("expected ignored Dockerfile parent directory in inventory")
	}

	assertIgnorePrecedenceIncluded(t, result, "app.txt", true)
}

func TestNestedBuildContextUsesOnlyItsOwnIgnoreFiles(t *testing.T) {
	projectRoot := t.TempDir()
	contextRoot := filepath.Join(projectRoot, "services", "api")

	writeFile(t, projectRoot, ".dockerignore", "*.txt\n")
	writeFile(t, projectRoot, "services/api/.dockerignore", "api-secret.env\n")
	writeFile(t, projectRoot, "services/api/Dockerfile", "FROM scratch\n")
	writeFile(t, projectRoot, "services/api/Dockerfile.dockerignore",
		"api-secret.env\napi.txt\n")
	writeFile(t, projectRoot, "services/api/api.txt", "application input\n")
	writeFile(t, projectRoot, "services/api/api-secret.env", "secret input\n")
	writeFile(t, projectRoot, "services/api/common.log", "ordinary input\n")

	result, err := Run(Options{
		Root:         contextRoot,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("scan with Dockerfile-specific ignore failed: %v", err)
	}

	expectedRootInfo, statErr := os.Stat(contextRoot)
	if statErr != nil {
		t.Fatalf("stat nested context root: %v", statErr)
	}

	actualRootInfo, statErr := os.Stat(result.Root)
	if statErr != nil {
		t.Fatalf("stat reported scan root: %v", statErr)
	}

	if !os.SameFile(expectedRootInfo, actualRootInfo) {
		t.Fatalf("scan root %q does not identify nested context %q",
			result.Root, contextRoot)
	}

	if result.IgnoreFile != "Dockerfile.dockerignore" {
		t.Fatalf("selected ignore file = %q, want Dockerfile.dockerignore",
			result.IgnoreFile)
	}

	assertIgnorePrecedenceIncluded(t, result, "api.txt", false)
	assertIgnorePrecedenceIncluded(t, result, "api-secret.env", false)
	assertIgnorePrecedenceIncluded(t, result, "common.log", true)

	if err := os.Remove(filepath.Join(contextRoot, "Dockerfile.dockerignore")); err != nil {
		t.Fatalf("remove Dockerfile-specific ignore file: %v", err)
	}

	fallback, err := Run(Options{
		Root:         contextRoot,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("scan with context-root ignore fallback failed: %v", err)
	}

	if fallback.IgnoreFile != ".dockerignore" {
		t.Fatalf("fallback ignore file = %q, want .dockerignore",
			fallback.IgnoreFile)
	}

	assertIgnorePrecedenceIncluded(t, fallback, "api.txt", true)
	assertIgnorePrecedenceIncluded(t, fallback, "api-secret.env", false)
	assertIgnorePrecedenceIncluded(t, fallback, "common.log", true)
}

func assertIgnorePrecedenceIncluded(
	t *testing.T,
	result Result,
	path string,
	wantIncluded bool,
) {
	t.Helper()

	for _, entry := range result.Files {
		if entry.Path != path {
			continue
		}

		if entry.Included != wantIncluded {
			t.Errorf("%s: included = %t, want %t",
				path, entry.Included, wantIncluded)
		}
		return
	}

	t.Errorf("path %q missing from inventory", path)
}
