package ignore

import (
	"bufio"
	"os"
	"path"
	"strings"
)

type Rule struct {
	Pattern string
	Negated bool
}

type Matcher struct {
	Rules []Rule
}

func Load(file string) (Matcher, error) {
	matcher := Matcher{}
	input, err := os.Open(file)
	if os.IsNotExist(err) {
		return matcher, nil
	}
	if err != nil {
		return matcher, err
	}
	defer input.Close()
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || line == "." {
			continue
		}
		negated := strings.HasPrefix(line, "!")
		line = strings.TrimPrefix(line, "!")
		line = strings.TrimPrefix(line, "/")
		line = strings.TrimSuffix(line, "/")
		if line != "" {
			matcher.Rules = append(matcher.Rules, Rule{Pattern: path.Clean(line), Negated: negated})
		}
	}
	return matcher, scanner.Err()
}

func (m Matcher) Match(name string, isDir bool) (bool, bool) {
	name = strings.TrimPrefix(path.Clean(name), "./")
	ignored := false
	for _, rule := range m.Rules {
		if matches(rule.Pattern, name, isDir) {
			ignored = !rule.Negated
		}
	}
	return ignored, ignored && isDir
}

func matches(pattern, name string, isDir bool) bool {
	if pattern == "**" || pattern == name {
		return true
	}
	if strings.Contains(pattern, "**/") {
		pattern = strings.ReplaceAll(pattern, "**/", "")
	}
	if matched, err := path.Match(pattern, name); err == nil && matched {
		return true
	}
	if strings.HasSuffix(name, "/") {
		name = strings.TrimSuffix(name, "/")
	}
	if !strings.Contains(pattern, "/") {
		for _, part := range strings.Split(name, "/") {
			if matched, err := path.Match(pattern, part); err == nil && matched {
				return true
			}
		}
	}
	if strings.HasPrefix(name, pattern+"/") {
		return true
	}
	return false
}
