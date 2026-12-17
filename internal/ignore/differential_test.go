package ignore

import (
	"runtime"
	"strings"
	"testing"

	mobypatternmatcher "github.com/moby/patternmatcher"
	mobyignorefile "github.com/moby/patternmatcher/ignorefile"
)

type differentialPath struct {
	name  string
	isDir bool
}

func TestMobyDifferentialCorpus(t *testing.T) {
	cases := []struct {
		name     string
		contents string
		paths    []differentialPath
	}{
		{
			name:     "leading-whitespace-comment",
			contents: "  # this is a comment\n",
			paths: []differentialPath{
				{name: "# this is a comment"},
				{name: "ordinary.txt"},
			},
		},
		{
			name:     "root-relative-pattern",
			contents: "node_modules\n",
			paths: []differentialPath{
				{name: "node_modules", isDir: true},
				{name: "node_modules/pkg/index.js"},
				{name: "apps/web/node_modules", isDir: true},
				{name: "apps/web/node_modules/pkg/index.js"},
			},
		},
		{
			name:     "recursive-globstar",
			contents: "**/node_modules\nlogs/**\n",
			paths: []differentialPath{
				{name: "node_modules", isDir: true},
				{name: "apps/web/node_modules", isDir: true},
				{name: "apps/web/node_modules/pkg/index.js"},
				{name: "logs", isDir: true},
				{name: "logs/app.log"},
				{name: "logs/archive/old.log"},
				{name: "other/app.log"},
			},
		},
		{
			name:     "ordered-negation",
			contents: "private/\n!private/keep.txt\n",
			paths: []differentialPath{
				{name: "private", isDir: true},
				{name: "private/keep.txt"},
				{name: "private/other.txt"},
				{name: "other/keep.txt"},
			},
		},
		{
			name:     "wildcards-and-character-ranges",
			contents: "*.log\nfile?.txt\nfile[0-9].dat\n",
			paths: []differentialPath{
				{name: "debug.log"},
				{name: "nested/debug.log"},
				{name: "file1.txt"},
				{name: "file12.txt"},
				{name: "file1.dat"},
				{name: "filex.dat"},
			},
		},
		{
			name:     "character-class-exclamation",
			contents: "[!a]\n",
			paths: []differentialPath{
				{name: "a"},
				{name: "b"},
				{name: "!"},
			},
		},
		{
			name:     "slash-and-dot-normalization",
			contents: "/logs/\n./tmp//\n",
			paths: []differentialPath{
				{name: "logs", isDir: true},
				{name: "logs/app.log"},
				{name: "tmp", isDir: true},
				{name: "tmp/cache.bin"},
				{name: "other/app.log"},
			},
		},
		{
			name:     "invalid-character-class",
			contents: "file[0-9\n",
		},
	}

	if runtime.GOOS != "windows" {
		cases = append(cases, struct {
			name     string
			contents string
			paths    []differentialPath
		}{
			name:     "escaped-metacharacter",
			contents: "literal\\*.txt\n",
			paths: []differentialPath{
				{name: "literal*.txt"},
				{name: "literal-one.txt"},
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual, actualErr := Parse(tc.contents)

			referencePatterns, err := mobyignorefile.ReadAll(
				strings.NewReader(tc.contents),
			)
			if err != nil {
				t.Fatalf("Moby ignorefile parsing failed: %v", err)
			}

			reference, referenceErr := mobypatternmatcher.New(
				referencePatterns,
			)

			if (actualErr != nil) != (referenceErr != nil) {
				t.Fatalf(
					"parser disagreement: Buildveil error=%v, Moby error=%v",
					actualErr,
					referenceErr,
				)
			}

			if actualErr != nil {
				return
			}

			for _, candidate := range tc.paths {
				actualIgnored, _ := actual.Match(
					candidate.name,
					candidate.isDir,
				)

				referenceIgnored, err := reference.MatchesOrParentMatches(
					candidate.name,
				)
				if err != nil {
					t.Fatalf(
						"Moby failed matching %q: %v",
						candidate.name,
						err,
					)
				}

				if actualIgnored != referenceIgnored {
					t.Errorf(
						"path %q (directory=%t): Buildveil ignored=%t, Moby ignored=%t",
						candidate.name,
						candidate.isDir,
						actualIgnored,
						referenceIgnored,
					)
				}
			}
		})
	}
}

// TestMobyUpstreamPatternCorpus compares Buildveil against representative
// cases from the pinned Moby patternmatcher upstream test suite.
func TestMobyUpstreamPatternCorpus(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
	}{
		{"**", "file"},
		{"**", "file/"},
		{"**/", "file"},
		{"**/", "file/"},
		{"**", "/"},
		{"**", "dir/file"},
		{"**/**", "dir/file"},
		{"dir/**", "dir/file"},
		{"dir/**", "dir/dir2/file"},
		{"**/dir", "dir"},
		{"**/dir", "dir/file"},
		{"**/dir2/*", "dir/dir2/file"},
		{"**/dir2/**", "dir/dir2/dir3/file"},
		{"**file", "file"},
		{"**file", "dir/file"},
		{"**/file", "dir/dir/file"},
		{"**/file*", "dir/dir/file.txt"},
		{"**/file*txt", "dir/dir/file.txt"},
		{"**/file*.txt", "dir/dir/file.txt"},
		{"**/file*.txt*", "dir/dir/file.txt"},
		{"**/**/*.txt", "dir/dir/file.txt"},
		{"**/**/*.txt2", "dir/dir/file.txt"},
		{"**/*.txt", "file.txt"},
		{"**/**/*.txt", "file.txt"},
		{"a**/*.txt", "a/file.txt"},
		{"a**/*.txt", "a/dir/file.txt"},
		{"a**/*.txt", "a/dir/dir/file.txt"},
		{"a/*.txt", "a/dir/file.txt"},
		{"a/*.txt", "a/file.txt"},
		{"a/*.txt**", "a/file.txt"},
		{"a[b-d]e", "ae"},
		{"a[b-d]e", "ace"},
		{"a[b-d]e", "aae"},
		{"a[^b-d]e", "aze"},
		{".*", ".foo"},
		{".*", "foo"},
		{"abc.def", "abcdef"},
		{"abc.def", "abc.def"},
		{"abc.def", "abcZdef"},
		{"abc?def", "abcZdef"},
		{"abc?def", "abcdef"},
		{"**/foo/bar", "foo/bar"},
		{"**/foo/bar", "dir/foo/bar"},
		{"**/foo/bar", "dir/dir2/foo/bar"},
		{"abc/**", "abc"},
		{"abc/**", "abc/def"},
		{"abc/**", "abc/def/ghi"},
		{"**/.foo", ".foo"},
		{"**/.foo", "bar.foo"},
		{"a(b)c/def", "a(b)c/def"},
		{"a(b)c/def", "a(b)c/xyz"},
		{"a.|)$(}+{bc", "a.|)$(}+{bc"},
		{"dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl",
			"dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl"},
		{"dist/*.whl",
			"dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl"},
	}

	for _, tc := range tests {
		t.Run(tc.pattern+"_"+tc.name, func(t *testing.T) {
			assertMobyIgnoreEquivalent(
				t,
				tc.pattern+"\n",
				[]differentialPath{{name: tc.name}},
			)
		})
	}

	multiRuleCases := []struct {
		name     string
		contents string
		path     string
	}{
		{
			name:     "directory-reincluded-but-child-excluded",
			contents: "**\n!util/docker/web\n",
			path:     "util/docker/web/foo",
		},
		{
			name:     "later-rule-excludes-reincluded-child",
			contents: "**\n!util/docker/web\nutil/docker/web/foo\n",
			path:     "util/docker/web/foo",
		},
		{
			name:     "single-file-reinclusion",
			contents: "**\n!dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl\n",
			path:     "dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl",
		},
		{
			name:     "wildcard-file-reinclusion",
			contents: "**\n!dist/*.whl\n",
			path:     "dist/proxy.py-2.4.0rc3.dev36+g08acad9-py3-none-any.whl",
		},
	}

	for _, tc := range multiRuleCases {
		t.Run("multi-rule-"+tc.name, func(t *testing.T) {
			assertMobyIgnoreEquivalent(
				t,
				tc.contents,
				[]differentialPath{{name: tc.path}},
			)
		})
	}

	if runtime.GOOS != "windows" {
		escapedCases := []struct {
			pattern string
			name    string
		}{
			{`a\*b`, "a*b"},
			{`[\\]a]`, "]"},
			{`[\\-]`, "-"},
			{`[x\\-]`, "x"},
			{`[x\\-]`, "-"},
			{`[\\-x]`, "x"},
			{`[\\-x]`, "-"},
		}

		for _, tc := range escapedCases {
			t.Run("unix-escaped-"+tc.pattern, func(t *testing.T) {
				assertMobyIgnoreEquivalent(
					t,
					tc.pattern+"\n",
					[]differentialPath{{name: tc.name}},
				)
			})
		}
	}

	invalidPatterns := []string{
		"[-]",
		"[x-]",
		"[-x]",
		"[a-b-c]",
		"[",
		"[^",
		"[^bc",
		"a[",
	}

	for _, pattern := range invalidPatterns {
		t.Run("invalid-"+pattern, func(t *testing.T) {
			assertMobyIgnoreEquivalent(t, pattern+"\n", nil)
		})
	}
}

// assertMobyIgnoreEquivalent compares parsing and matching behaviour against
// the pinned Moby ignorefile and patternmatcher implementations.
func assertMobyIgnoreEquivalent(
	t *testing.T,
	contents string,
	candidates []differentialPath,
) {
	t.Helper()

	actual, actualErr := Parse(contents)

	referencePatterns, err := mobyignorefile.ReadAll(
		strings.NewReader(contents),
	)
	if err != nil {
		t.Fatalf("Moby ignorefile parsing failed: %v", err)
	}

	reference, referenceErr := mobypatternmatcher.New(referencePatterns)

	if (actualErr != nil) != (referenceErr != nil) {
		t.Fatalf(
			"parser disagreement: Buildveil error=%v, Moby error=%v",
			actualErr,
			referenceErr,
		)
	}

	if actualErr != nil {
		return
	}

	for _, candidate := range candidates {
		actualIgnored, _ := actual.Match(
			candidate.name,
			candidate.isDir,
		)

		referenceIgnored, err := reference.MatchesOrParentMatches(
			candidate.name,
		)
		if err != nil {
			t.Fatalf(
				"Moby failed matching %q: %v",
				candidate.name,
				err,
			)
		}

		if actualIgnored != referenceIgnored {
			t.Errorf(
				"path %q: Buildveil ignored=%t, Moby ignored=%t",
				candidate.name,
				actualIgnored,
				referenceIgnored,
			)
		}
	}
}

// Windows uses backslash as its native path separator. Moby normalizes
// these patterns through filepath.Clean and filepath.ToSlash.
func TestMobyWindowsPathSeparatorCorpus(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific path separator semantics")
	}

	cases := []struct {
		name     string
		contents string
		path     string
	}{
		{
			name:     "trailing-backslash",
			contents: "logs\\\n",
			path:     "logs/app.log",
		},
		{
			name:     "nested-backslash-separators",
			contents: "logs\\cache\\\n",
			path:     "logs/cache/file.txt",
		},
		{
			name:     "backslash-separated-pattern",
			contents: "private\\keys\n",
			path:     "private/keys/id_rsa",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMobyIgnoreEquivalent(
				t,
				tc.contents,
				[]differentialPath{{name: tc.path}},
			)
		})
	}
}

func TestMobyIgnorefileNormalizationCorpus(t *testing.T) {
	cases := []struct {
		name     string
		contents string
		paths    []differentialPath
	}{
		{
			name:     "utf8-bom",
			contents: "\uFEFF# comment\nprivate/\n",
			paths: []differentialPath{
				{name: "private", isDir: true},
				{name: "private/key.txt"},
			},
		},
		{
			name:     "absolute-looking-patterns",
			contents: "/logs/\n",
			paths: []differentialPath{
				{name: "logs", isDir: true},
				{name: "logs/app.log"},
			},
		},
		{
			name:     "whitespace-around-negation",
			contents: "private/\n! /private/keep.txt \n",
			paths: []differentialPath{
				{name: "private/keep.txt"},
				{name: "private/other.txt"},
			},
		},
		{
			name:     "single-negation-marker",
			contents: "!\n",
		},
		{
			name:     "negation-with-only-whitespace",
			contents: "!   \n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMobyIgnoreEquivalent(t, tc.contents, tc.paths)
		})
	}
}
func TestMobyIgnorefileNewlineCorpus(t *testing.T) {
	cases := []struct {
		name     string
		contents string
		paths    []differentialPath
	}{
		{
			name:     "crlf",
			contents: "private/\r\n!private/keep.txt\r\n*.tmp\r\n",
			paths: []differentialPath{
				{name: "private", isDir: true},
				{name: "private/keep.txt"},
				{name: "private/drop.txt"},
				{name: "scratch.tmp"},
			},
		},
		{
			name:     "mixed-lf-and-crlf",
			contents: "cache/\r\n!cache/keep.txt\nlogs/\r\n!logs/important.log\n",
			paths: []differentialPath{
				{name: "cache", isDir: true},
				{name: "cache/keep.txt"},
				{name: "cache/drop.txt"},
				{name: "logs", isDir: true},
				{name: "logs/important.log"},
				{name: "logs/other.log"},
			},
		},
		{
			name:     "bom-with-crlf",
			contents: "\uFEFF# comment\r\nsecret/\r\n!secret/keep.txt\r\n",
			paths: []differentialPath{
				{name: "secret", isDir: true},
				{name: "secret/keep.txt"},
				{name: "secret/drop.txt"},
			},
		},
		{
			name:     "blank-lines-with-crlf",
			contents: "\r\nprivate/\r\n\r\n!private/keep.txt\r\n",
			paths: []differentialPath{
				{name: "private", isDir: true},
				{name: "private/keep.txt"},
				{name: "private/drop.txt"},
			},
		},
		{
			name:     "whitespace-with-crlf",
			contents: "logs/   \r\n!logs/important.log \r\n",
			paths: []differentialPath{
				{name: "logs", isDir: true},
				{name: "logs/important.log"},
				{name: "logs/other.log"},
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			assertMobyIgnoreEquivalent(t, tc.contents, tc.paths)
		})
	}
}

func TestMobyIgnorefileRejectsOversizedPatternLine(t *testing.T) {
	contents := strings.Repeat("a", 70*1024) + "\n"

	_, buildveilErr := Parse(contents)
	_, mobyErr := mobyignorefile.ReadAll(strings.NewReader(contents))

	if mobyErr == nil {
		t.Fatal("expected pinned Moby parser to reject a line exceeding its scanner limit")
	}
	if buildveilErr == nil {
		t.Fatal("Buildveil accepted an oversized pattern line that Moby rejects")
	}
}
