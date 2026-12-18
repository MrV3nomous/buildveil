package scan

import "testing"

func TestMonorepoInventoryKeepsBuildContextsIndependent(t *testing.T) {
	repo := t.TempDir()

	fixtures := map[string]string{
		"Dockerfile":      "FROM scratch\n",
		".dockerignore":   "root-secret.env\n",
		"README.md":       "workspace documentation\n",
		"root-secret.env": "root-only secret\n",

		"services/api/Dockerfile":        "FROM scratch\n",
		"services/api/.dockerignore":     "secrets/token.txt\n",
		"services/api/src/main.go":       "package main\n",
		"services/api/secrets/token.txt": "api secret\n",
		"services/api/root-secret.env":   "api-local file\n",

		"services/web/Dockerfile":            "FROM scratch\n",
		"services/web/.dockerignore":         "testdata/fixture.json\n",
		"services/web/app/index.js":          "export default 1;\n",
		"services/web/testdata/fixture.json": "{\"fixture\":true}\n",
		"services/web/root-secret.env":       "web-local file\n",
	}

	for path, content := range fixtures {
		writeFile(t, repo, path, content)
	}

	cases := []struct {
		name       string
		root       string
		dockerfile string
		ignoreFile string
		included   map[string]string
		excluded   map[string]string
	}{
		{
			name:       "workspace root context",
			root:       repo,
			dockerfile: "Dockerfile",
			ignoreFile: ".dockerignore",
			included: map[string]string{
				"Dockerfile":                         fixtures["Dockerfile"],
				".dockerignore":                      fixtures[".dockerignore"],
				"README.md":                          fixtures["README.md"],
				"services/api/Dockerfile":            fixtures["services/api/Dockerfile"],
				"services/api/.dockerignore":         fixtures["services/api/.dockerignore"],
				"services/api/src/main.go":           fixtures["services/api/src/main.go"],
				"services/api/secrets/token.txt":     fixtures["services/api/secrets/token.txt"],
				"services/api/root-secret.env":       fixtures["services/api/root-secret.env"],
				"services/web/Dockerfile":            fixtures["services/web/Dockerfile"],
				"services/web/.dockerignore":         fixtures["services/web/.dockerignore"],
				"services/web/app/index.js":          fixtures["services/web/app/index.js"],
				"services/web/testdata/fixture.json": fixtures["services/web/testdata/fixture.json"],
				"services/web/root-secret.env":       fixtures["services/web/root-secret.env"],
			},
			excluded: map[string]string{
				"root-secret.env": fixtures["root-secret.env"],
			},
		},
		{
			name:       "API service context",
			root:       repo + "/services/api",
			dockerfile: "Dockerfile",
			ignoreFile: ".dockerignore",
			included: map[string]string{
				"Dockerfile":      fixtures["services/api/Dockerfile"],
				".dockerignore":   fixtures["services/api/.dockerignore"],
				"src/main.go":     fixtures["services/api/src/main.go"],
				"root-secret.env": fixtures["services/api/root-secret.env"],
			},
			excluded: map[string]string{
				"secrets/token.txt": fixtures["services/api/secrets/token.txt"],
			},
		},
		{
			name:       "web service context",
			root:       repo + "/services/web",
			dockerfile: "Dockerfile",
			ignoreFile: ".dockerignore",
			included: map[string]string{
				"Dockerfile":      fixtures["services/web/Dockerfile"],
				".dockerignore":   fixtures["services/web/.dockerignore"],
				"app/index.js":    fixtures["services/web/app/index.js"],
				"root-secret.env": fixtures["services/web/root-secret.env"],
			},
			excluded: map[string]string{
				"testdata/fixture.json": fixtures["services/web/testdata/fixture.json"],
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			result, err := Run(Options{
				Root:         tc.root,
				Dockerfile:   tc.dockerfile,
				MaxFileBytes: 4096,
			})
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}

			if result.IgnoreFile != tc.ignoreFile {
				t.Fatalf("effective ignore file = %q, want %q",
					result.IgnoreFile, tc.ignoreFile)
			}

			inventory := make(map[string]FileEntry, len(result.Files))
			for _, entry := range result.Files {
				inventory[entry.Path] = entry
			}

			var expectedIncludedBytes int64
			for path, content := range tc.included {
				expectedIncludedBytes += int64(len(content))

				entry, exists := inventory[path]
				if !exists {
					t.Errorf("included path %q missing", path)
					continue
				}
				if !entry.Included {
					t.Errorf("%q should be included", path)
				}
				if entry.Size != int64(len(content)) {
					t.Errorf("%s size = %d, want %d",
						path, entry.Size, len(content))
				}
			}

			var expectedExcludedBytes int64
			for path, content := range tc.excluded {
				expectedExcludedBytes += int64(len(content))

				entry, exists := inventory[path]
				if !exists {
					t.Errorf("excluded path %q missing", path)
					continue
				}
				if entry.Included {
					t.Errorf("%q should be excluded", path)
				}
				if entry.Size != int64(len(content)) {
					t.Errorf("%s size = %d, want %d",
						path, entry.Size, len(content))
				}
			}

			if result.Summary.IncludedFiles != len(tc.included) {
				t.Errorf("included files = %d, want %d",
					result.Summary.IncludedFiles, len(tc.included))
			}
			if result.Summary.ExcludedFiles != len(tc.excluded) {
				t.Errorf("excluded files = %d, want %d",
					result.Summary.ExcludedFiles, len(tc.excluded))
			}
			if result.Summary.IncludedBytes != expectedIncludedBytes {
				t.Errorf("included bytes = %d, want %d",
					result.Summary.IncludedBytes, expectedIncludedBytes)
			}
			if result.Summary.ExcludedBytes != expectedExcludedBytes {
				t.Errorf("excluded bytes = %d, want %d",
					result.Summary.ExcludedBytes, expectedExcludedBytes)
			}

			for _, path := range []string{tc.dockerfile, tc.ignoreFile} {
				if !inventory[path].Metadata {
					t.Errorf("%s should be marked as metadata", path)
				}
			}

			if result.Summary.Incomplete {
				t.Error("expected a complete monorepo inventory")
			}
		})
	}
}
