package ignore

import (
	"os"
	"path/filepath"
	"testing"
)

func writeIgnoreFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), ".dockerignore")
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLastMatchingRuleWins(t *testing.T) {
	matcher := Matcher{Rules: []Rule{{Pattern: "secrets", Negated: false}, {Pattern: "secrets/allowed.txt", Negated: true}}}
	if ignored, _ := matcher.Match("secrets/allowed.txt", false); ignored {
		t.Fatal("expected later negation to include file")
	}
	if ignored, _ := matcher.Match("secrets/private.txt", false); !ignored {
		t.Fatal("expected file to remain ignored")
	}
}

func TestDockerPatternsAreContextRootRelative(t *testing.T) {
	matcher, err := Load(writeIgnoreFile(t, "node_modules\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ignored, _ := matcher.Match("node_modules/pkg/index.js", false); !ignored {
		t.Fatal("expected root node_modules directory to be ignored")
	}
	if ignored, _ := matcher.Match("apps/web/node_modules/pkg/index.js", false); ignored {
		t.Fatal("root-relative pattern must not match nested directories")
	}
}

func TestRecursivePatternMatchesNestedDirectory(t *testing.T) {
	matcher, err := Load(writeIgnoreFile(t, "**/node_modules\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ignored, _ := matcher.Match("apps/web/node_modules/pkg/index.js", false); !ignored {
		t.Fatal("expected recursive pattern to match nested directory")
	}
}

func TestNegationCanReincludeNestedFile(t *testing.T) {
	matcher, err := Load(writeIgnoreFile(t, "private\n!private/keep.txt\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ignored, _ := matcher.Match("private/keep.txt", false); ignored {
		t.Fatal("expected later negation to reinclude file")
	}
	if ignored, _ := matcher.Match("private/other.txt", false); !ignored {
		t.Fatal("expected other file to remain excluded")
	}
}

func TestParseOnlyIgnoresCommentsStartingAtFirstColumn(t *testing.T) {
	matcher, err := Parse(
		"# actual comment\n  # this is a pattern\n*.log\n",
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(matcher.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %#v", matcher.Rules)
	}

	if matcher.Rules[0].Pattern != "# this is a pattern" {
		t.Fatalf("unexpected first pattern: %#v", matcher.Rules[0])
	}

	if matcher.Rules[1].Pattern != "*.log" {
		t.Fatalf("unexpected second pattern: %#v", matcher.Rules[1])
	}

	if ignored, _ := matcher.Match("# this is a pattern", false); !ignored {
		t.Fatal("expected the leading-whitespace pattern to match")
	}
}

func TestMayReincludeBelowOnlyTraversesPotentialNegationAncestors(t *testing.T) {
	matcher, err := Parse("private/\n!private/keep.txt\n!other/keep.txt\n")
	if err != nil {
		t.Fatal(err)
	}
	if !matcher.MayReincludeBelow("private") {
		t.Fatal("expected negation below private to require traversal")
	}
	if matcher.MayReincludeBelow("unrelated") {
		t.Fatal("unrelated negation should not prevent pruning")
	}
}

func TestCharacterClassUsesMobyNegationSyntax(t *testing.T) {
	literalSet, err := Parse("[!a]\n")
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"a", "!"} {
		ignored, _ := literalSet.Match(name, false)
		if !ignored {
			t.Errorf("[!a] should match %q", name)
		}
	}

	if ignored, _ := literalSet.Match("b", false); ignored {
		t.Error("[!a] must not match b")
	}

	negatedSet, err := Parse("[^a]\n")
	if err != nil {
		t.Fatal(err)
	}

	if ignored, _ := negatedSet.Match("a", false); ignored {
		t.Error("[^a] must not match a")
	}

	if ignored, _ := negatedSet.Match("b", false); !ignored {
		t.Error("[^a] should match b")
	}
}
