package ignore

import "testing"

func TestLastMatchingRuleWins(t *testing.T) {
	matcher := Matcher{Rules: []Rule{{Pattern: "secrets", Negated: false}, {Pattern: "secrets/allowed.txt", Negated: true}}}
	if ignored, _ := matcher.Match("secrets/allowed.txt", false); ignored {
		t.Fatal("expected later negation to include file")
	}
	if ignored, _ := matcher.Match("secrets/private.txt", false); !ignored {
		t.Fatal("expected file to remain ignored")
	}
}

func TestDirectoryPatternMatchesNestedFiles(t *testing.T) {
	matcher := Matcher{Rules: []Rule{{Pattern: "node_modules", Negated: false}}}
	if ignored, _ := matcher.Match("apps/web/node_modules/pkg/index.js", false); !ignored {
		t.Fatal("expected nested directory pattern to match")
	}
}
