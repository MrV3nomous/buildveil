package ignore

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/safeio"
)

type Rule struct {
	Pattern string `json:"pattern"`
	Negated bool   `json:"negated"`
	Line    int    `json:"line"`
	expr    *regexp.Regexp
}

type Decision struct {
	Line    int    `json:"line"`
	Pattern string `json:"pattern"`
	Ignored bool   `json:"ignored"`
}

type Matcher struct {
	Rules []Rule `json:"rules"`
}

func Load(file string) (Matcher, error) {
	input, err := safeio.ReadRegularFile(file, 1<<20)
	if os.IsNotExist(err) {
		return Matcher{Rules: []Rule{}}, nil
	}
	if err != nil {
		return Matcher{}, err
	}
	return Parse(string(input))
}

func Parse(content string) (Matcher, error) {
	matcher := Matcher{Rules: []Rule{}}
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if lineNumber == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		// Moby treats a line as a comment only when '#' is the first character.
		if strings.HasPrefix(line, "#") {
			continue
		}

		line = strings.TrimSpace(line)
		if line == "" || line == "." {
			continue
		}
		negated := strings.HasPrefix(line, "!")
		if negated {
			line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
			if line == "" {
				return Matcher{}, fmt.Errorf("invalid ignore pattern at line %d", lineNumber)
			}
		}
		line = filepath.Clean(line)
		line = filepath.ToSlash(line)
		if len(line) > 1 && strings.HasPrefix(line, "/") {
			line = line[1:]
		}
		if line == "." || line == "" {
			continue
		}

		// Match Moby's filepath.Match validation before compiling.
		// Convert slash-delimited paths back to native form for validation.
		if _, patternErr := filepath.Match(filepath.FromSlash(line), "."); patternErr != nil {
			return Matcher{}, fmt.Errorf("invalid ignore pattern at line %d: %w", lineNumber, patternErr)
		}

		expr, compileErr := compilePattern(line)
		if compileErr != nil {
			return Matcher{}, fmt.Errorf("invalid ignore pattern at line %d: %w", lineNumber, compileErr)
		}
		matcher.Rules = append(matcher.Rules, Rule{Pattern: line, Negated: negated, Line: lineNumber, expr: expr})
	}
	if err := scanner.Err(); err != nil {
		return Matcher{}, err
	}
	return matcher, nil
}

func (m Matcher) Explain(name string, isDir bool) (bool, []Decision) {
	name = strings.TrimPrefix(path.Clean(strings.ReplaceAll(name, "\\", "/")), "./")
	if name == "." || name == "" {
		return false, nil
	}
	ignored := false
	decisions := make([]Decision, 0)
	for _, rule := range m.Rules {
		if rule.expr == nil {
			compiled, err := compilePattern(rule.Pattern)
			if err != nil {
				continue
			}
			rule.expr = compiled
		}
		if !ruleMatches(rule, name, isDir) {
			continue
		}
		ignored = !rule.Negated
		decisions = append(decisions, Decision{Line: rule.Line, Pattern: rule.Pattern, Ignored: ignored})
	}
	return ignored, decisions
}

func (m Matcher) Match(name string, isDir bool) (bool, bool) {
	ignored, _ := m.Explain(name, isDir)
	return ignored, ignored && isDir
}

// MayReincludeBelow reports whether a negation rule could match a descendant
// of an ignored directory. It deliberately errs on the side of traversal when
// a glob could match the directory's first path component.
func (m Matcher) MayReincludeBelow(directory string) bool {
	directory = strings.Trim(path.Clean(strings.ReplaceAll(directory, "\\", "/")), "/")
	if directory == "" || directory == "." {
		return true
	}
	directoryPrefix := strings.Split(directory, "/")[0]
	for _, rule := range m.Rules {
		if !rule.Negated {
			continue
		}
		patternPrefix := strings.Split(rule.Pattern, "/")[0]
		matched, err := path.Match(patternPrefix, directoryPrefix)
		if err != nil || matched {
			return true
		}
	}
	return false
}

func ruleMatches(rule Rule, name string, isDir bool) bool {
	if rule.expr.MatchString(name) {
		return true
	}
	parts := strings.Split(name, "/")
	limit := len(parts)
	if !isDir && limit > 0 {
		limit--
	}
	for i := 1; i <= limit; i++ {
		parent := strings.Join(parts[:i], "/")
		if rule.expr.MatchString(parent) {
			return true
		}
	}
	return false
}

func compilePattern(pattern string) (*regexp.Regexp, error) {
	var output strings.Builder
	output.WriteString("^")
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				i++
				if i+1 < len(runes) && runes[i+1] == '/' {
					i++
					output.WriteString("(?:.*/)?")
				} else {
					output.WriteString(".*")
				}
			} else {
				output.WriteString("[^/]*")
			}
		case '?':
			output.WriteString("[^/]")
		case '[':
			end := i + 1
			for end < len(runes) && runes[end] != ']' {
				end++
			}
			if end == len(runes) {
				return nil, fmt.Errorf("unterminated character class")
			}
			output.WriteString("[")
			output.WriteString(string(runes[i+1 : end]))
			output.WriteString("]")
			i = end
		case '\\':
			if i+1 < len(runes) {
				i++
				output.WriteString(regexp.QuoteMeta(string(runes[i])))
			} else {
				output.WriteString("\\\\")
			}
		default:
			output.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	output.WriteString("$")
	return regexp.Compile(output.String())
}
