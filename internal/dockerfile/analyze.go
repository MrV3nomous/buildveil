package dockerfile

import (
	"bufio"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/safeio"
)

type Instruction struct {
	Name string   `json:"name"`
	Line int      `json:"line"`
	Args []string `json:"args"`
	Raw  string   `json:"raw"`
}

type CopyCheck struct {
	Line        int    `json:"line"`
	Instruction string `json:"instruction"`
	Source      string `json:"source"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
}

type Diagnostic struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
}

type heredocMarker struct {
	delimiter string
	stripTabs bool
}

var instructionPattern = regexp.MustCompile(`(?i)^([a-z]+)\s+(.*)$`)

const maxDockerfileBytes int64 = 64 << 20

func Parse(file string) ([]Instruction, error) {
	input, err := safeio.ReadRegularFile(file, maxDockerfileBytes)
	if err != nil {
		return nil, err
	}
	return ParseContent(string(input))
}

func ParseContent(content string) ([]Instruction, error) {
	escape, err := dockerfileEscapeCharacter(content)
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	instructions := make([]Instruction, 0)
	var current strings.Builder
	startLine := 0
	lineNumber := 0
	continuationPending := false
	pendingHeredocs := make([]heredocMarker, 0)
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimRight(scanner.Text(), " \t\r")
		if len(pendingHeredocs) > 0 {
			marker := pendingHeredocs[0]
			terminator := line
			if marker.stripTabs {
				terminator = strings.TrimLeft(terminator, "\t")
			}
			if terminator == marker.delimiter {
				pendingHeredocs = pendingHeredocs[1:]
			}
			continue
		}
		if current.Len() == 0 {
			trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				// Parser directives and comments are not instruction continuations,
				// even when their final character is the selected escape rune.
				continue
			}
		}
		if current.Len() == 0 {
			startLine = lineNumber
		}
		escapeText := string(escape)
		continued := strings.HasSuffix(line, escapeText)
		if continued {
			line = strings.TrimSuffix(line, escapeText)
		}
		current.WriteString(line)
		current.WriteByte(' ')
		if continued {
			continuationPending = true
			continue
		}
		continuationPending = false
		raw := strings.TrimSpace(current.String())
		current.Reset()
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		match := instructionPattern.FindStringSubmatch(raw)
		if len(match) != 3 {
			return nil, fmt.Errorf("Dockerfile line %d: invalid instruction syntax", startLine)
		}
		args, parseErr := splitArgs(match[2], escape)
		if parseErr != nil {
			return nil, fmt.Errorf("Dockerfile line %d: %w", startLine, parseErr)
		}
		instruction := Instruction{Name: strings.ToUpper(match[1]), Line: startLine, Args: args, Raw: raw}
		instructions = append(instructions, instruction)
		if instruction.Name == "RUN" || instruction.Name == "COPY" || instruction.Name == "ADD" {
			pendingHeredocs = append(pendingHeredocs, heredocMarkers(args)...)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if continuationPending {
		return nil, fmt.Errorf("Dockerfile line %d: file ends with a line continuation", startLine)
	}
	if len(pendingHeredocs) > 0 {
		return nil, fmt.Errorf("Dockerfile: heredoc delimiter %q was not terminated", pendingHeredocs[0].delimiter)
	}
	if current.Len() > 0 {
		raw := strings.TrimSpace(current.String())
		match := instructionPattern.FindStringSubmatch(raw)
		if len(match) != 3 {
			return nil, fmt.Errorf("Dockerfile line %d: invalid instruction syntax", startLine)
		}
		args, parseErr := splitArgs(match[2], escape)
		if parseErr != nil {
			return nil, fmt.Errorf("Dockerfile line %d: %w", startLine, parseErr)
		}
		instructions = append(instructions, Instruction{Name: strings.ToUpper(match[1]), Line: startLine, Args: args, Raw: raw})
	}
	return instructions, nil
}

func heredocMarkers(args []string) []heredocMarker {
	markers := make([]heredocMarker, 0)
	for _, argument := range args {
		if !strings.HasPrefix(argument, "<<") {
			continue
		}
		value := strings.TrimPrefix(argument, "<<")
		stripTabs := strings.HasPrefix(value, "-")
		value = strings.TrimPrefix(value, "-")
		if value == "" || strings.ContainsAny(value, "\r\n\x00") {
			continue
		}
		markers = append(markers, heredocMarker{delimiter: value, stripTabs: stripTabs})
	}
	return markers
}

func dockerfileEscapeCharacter(content string) (rune, error) {
	escape := rune('\\')
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			break
		}
		comment := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		key, value, found := strings.Cut(comment, "=")
		if !found {
			// Docker parser directives must appear before ordinary comments.
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		switch key {
		case "syntax", "check":
			// Other recognized parser directives may precede escape.
			continue
		case "escape":
			value = strings.TrimSpace(value)
			if value == "\\" {
				return rune('\\'), nil
			}
			if value == "`" {
				return '`', nil
			}
			return 0, fmt.Errorf("Dockerfile parser directive escape must be either backslash or backtick")
		default:
			break
		}
		break
	}
	return escape, nil
}

func splitArgs(value string, escapeCharacter rune) ([]string, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		var args []string
		if err := json.Unmarshal([]byte(value), &args); err != nil {
			return nil, fmt.Errorf("invalid JSON instruction: %w", err)
		}
		return args, nil
	}
	args := make([]string, 0)
	var token strings.Builder
	var quote rune
	escaped := false
	for _, character := range value {
		if escaped {
			token.WriteRune(character)
			escaped = false
			continue
		}
		if character == escapeCharacter && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			} else {
				token.WriteRune(character)
			}
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			continue
		}
		if character == ' ' || character == '\t' {
			if token.Len() > 0 {
				args = append(args, token.String())
				token.Reset()
			}
			continue
		}
		token.WriteRune(character)
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote")
	}
	if escaped {
		token.WriteRune(escapeCharacter)
	}
	if token.Len() > 0 {
		args = append(args, token.String())
	}
	return args, nil
}

func Analyze(file string) ([]Diagnostic, error) {
	instructions, err := Parse(file)
	if err != nil {
		return nil, err
	}
	return AnalyzeInstructions(instructions), nil
}

func AnalyzeContent(content string) ([]Diagnostic, error) {
	instructions, err := ParseContent(content)
	if err != nil {
		return nil, err
	}
	return AnalyzeInstructions(instructions), nil
}

type stageState struct {
	userRoot        bool
	seenHealthcheck bool
	seenWorkdir     bool
}

func AnalyzeInstructions(instructions []Instruction) []Diagnostic {
	diagnostics := make([]Diagnostic, 0)
	state := stageState{userRoot: true}
	aliases := map[string]int{}
	stages := map[string]stageState{}
	currentAlias := ""
	saveStage := func() {
		if currentAlias != "" {
			stages[currentAlias] = state
		}
	}

	for _, instruction := range instructions {
		joined := strings.Join(instruction.Args, " ")
		switch instruction.Name {
		case "FROM":
			saveStage()
			parts := instruction.Args
			imageIndex := 0
			for imageIndex < len(parts) && strings.HasPrefix(parts[imageIndex], "--") {
				flag := parts[imageIndex]
				imageIndex++
				if !strings.Contains(flag, "=") && strings.EqualFold(flag, "--platform") && imageIndex < len(parts) {
					imageIndex++
				}
			}
			base := ""
			if imageIndex < len(parts) {
				base = strings.ToLower(parts[imageIndex])
				if mutableLatestTag(parts[imageIndex]) {
					diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-BASE-001", Severity: "warning", Line: instruction.Line, Message: "Base image uses the mutable latest tag."})
				}
			}
			if inherited, exists := stages[base]; exists {
				state = inherited
			} else {
				state = stageState{userRoot: true}
			}
			currentAlias = ""
			for i := imageIndex; i+1 < len(parts); i++ {
				if strings.EqualFold(parts[i], "AS") {
					alias := strings.ToLower(parts[i+1])
					if prior, exists := aliases[alias]; exists {
						diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-STAGE-001", Severity: "warning", Line: instruction.Line, Message: fmt.Sprintf("Build stage alias %q shadows an earlier alias from line %d.", alias, prior)})
					}
					aliases[alias] = instruction.Line
					currentAlias = alias
					break
				}
			}
			saveStage()
		case "USER":
			state.userRoot = isRootUser(instruction.Args)
		case "WORKDIR":
			state.seenWorkdir = true
		case "RUN":
			if strings.Contains(joined, "cd ") && !state.seenWorkdir {
				diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-WORKDIR-001", Severity: "warning", Line: instruction.Line, Message: "RUN changes directories without a preceding WORKDIR instruction."})
			}
			if strings.Contains(joined, "apt-get update") && !strings.Contains(joined, "apt-get install") {
				diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-APT-001", Severity: "warning", Line: instruction.Line, Message: "apt-get update is not combined with apt-get install."})
			}
		case "ADD":
			diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-ADD-001", Severity: "info", Line: instruction.Line, Message: "Review whether ADD can be replaced with COPY."})
		case "ARG", "ENV":
			if regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key)`).MatchString(joined) {
				diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-SECRET-001", Severity: "high", Line: instruction.Line, Message: "Potential secret value or secret-bearing variable declared in Dockerfile metadata."})
			}
		case "HEALTHCHECK":
			state.seenHealthcheck = len(instruction.Args) == 0 || !strings.EqualFold(instruction.Args[0], "NONE")
		}
		saveStage()
	}
	if state.userRoot {
		diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-USER-001", Severity: "warning", Line: 0, Message: "The final Dockerfile stage does not declare a provably non-root USER."})
	}
	if !state.seenHealthcheck {
		diagnostics = append(diagnostics, Diagnostic{Rule: "BVF-HEALTHCHECK-001", Severity: "info", Line: 0, Message: "No HEALTHCHECK instruction was found in the final Dockerfile stage or its inherited base stage."})
	}
	return diagnostics
}

func mutableLatestTag(reference string) bool {
	if strings.Contains(reference, "@") {
		return false
	}
	lastSlash := strings.LastIndex(reference, "/")
	lastColon := strings.LastIndex(reference, ":")
	if lastColon <= lastSlash {
		return false
	}
	return strings.EqualFold(reference[lastColon+1:], "latest")
}

func isRootUser(arguments []string) bool {
	if len(arguments) == 0 {
		return true
	}
	user := strings.SplitN(arguments[0], ":", 2)[0]
	if strings.Contains(user, "$") {
		// The effective UID cannot be proven statically when it is expanded
		// from an ARG/ENV value. Do not treat an unknown value as safe.
		return true
	}
	if numericUID, err := strconv.ParseUint(user, 10, 32); err == nil {
		return numericUID == 0
	}
	return strings.EqualFold(user, "root")
}

func CheckSources(instructions []Instruction, files map[string]bool, ignored map[string]bool) []CopyCheck {
	return CheckSourcesWithMetadata(instructions, files, ignored, nil)
}

func CheckSourcesWithMetadata(instructions []Instruction, files map[string]bool, ignored map[string]bool, metadataPaths map[string]bool) []CopyCheck {
	metadata := make(map[string]struct{}, len(metadataPaths))
	for path, enabled := range metadataPaths {
		if enabled {
			metadata[normalizeSourcePath(path)] = struct{}{}
		}
	}

	checks := make([]CopyCheck, 0)
	for _, instruction := range instructions {
		if instruction.Name != "COPY" && instruction.Name != "ADD" {
			continue
		}
		args := append([]string{}, instruction.Args...)
		fromStage := false
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			flag := args[0]
			key := strings.SplitN(flag, "=", 2)[0]
			if key == "--from" {
				fromStage = true
			}
			args = args[1:]
			if !strings.Contains(flag, "=") && (key == "--from" || key == "--chown" || key == "--chmod" || key == "--exclude" || key == "--checksum") && len(args) > 0 {
				args = args[1:]
			}
		}
		if len(args) < 2 || fromStage {
			continue
		}
		for _, source := range args[:len(args)-1] {
			if strings.HasPrefix(source, "<<") {
				// A Dockerfile heredoc is embedded instruction content, not a
				// filesystem path in the build context.
				continue
			}
			check := CopyCheck{Line: instruction.Line, Instruction: instruction.Name, Source: source}
			if isDynamicOrRemoteSource(source) {
				check.Status = "UNCHECKED"
				check.Reason = "Dynamic or remote source cannot be resolved from the local context."
				checks = append(checks, check)
				continue
			}
			normalized := normalizeSourcePath(source)
			if strings.HasPrefix(normalized, "../") || filepath.IsAbs(source) || normalized == ".." {
				check.Status = "MISSING"
				check.Reason = "Source resolves outside the local build context."
				checks = append(checks, check)
				continue
			}
			matched := false
			matchedMetadata := false
			for candidate := range files {
				if !sourceMatches(normalized, candidate) {
					continue
				}
				if _, isMetadata := metadata[normalizeSourcePath(candidate)]; isMetadata {
					matchedMetadata = true
					continue
				}
				matched = true
			}
			switch {
			case matched:
				check.Status = "OK"
			case matchedMetadata:
				check.Status = "METADATA"
				check.Reason = "Source is Docker build metadata. Docker sends this file to the builder, but it cannot be copied into the image."
			case hasIgnoredSource(normalized, ignored):
				check.Status = "EXCLUDED"
				check.Reason = "Source exists but is excluded by the effective ignore rules."
			default:
				check.Status = "MISSING"
				check.Reason = "No matching local context source was found."
			}
			checks = append(checks, check)
		}
	}
	return checks
}

func hasIgnoredSource(source string, ignored map[string]bool) bool {
	source = strings.TrimSuffix(normalizeSourcePath(source), "/")
	for candidate := range ignored {
		candidate = strings.TrimSuffix(normalizeSourcePath(candidate), "/")
		// An ignored directory may have been pruned from the inventory, so the
		// source can be excluded by an ancestor even when no child entry exists.
		if sourceMatches(source, candidate) ||
			strings.HasPrefix(candidate, source+"/") ||
			strings.HasPrefix(source, candidate+"/") {
			return true
		}
	}
	return false
}

func sourceMatches(source string, candidate string) bool {
	source = strings.TrimSuffix(filepath.ToSlash(filepath.Clean(source)), "/")
	candidate = strings.TrimSuffix(filepath.ToSlash(filepath.Clean(candidate)), "/")
	if source == "." {
		return candidate != "" && candidate != "."
	}
	if candidate == source || strings.HasPrefix(candidate, source+"/") {
		return true
	}
	matched, err := path.Match(source, candidate)
	return err == nil && matched
}

func normalizeSourcePath(value string) string {
	value = filepath.ToSlash(filepath.Clean(filepath.FromSlash(value)))
	return strings.TrimPrefix(value, "./")
}

// isDynamicOrRemoteSource identifies sources that cannot be resolved against
// the local build-context inventory. Scheme matching is case-insensitive, as
// URI schemes are not case-sensitive.
func isDynamicOrRemoteSource(source string) bool {
	if strings.Contains(source, "$") {
		return true
	}
	lower := strings.ToLower(source)
	for _, prefix := range []string{
		"http://", "https://", "ssh://", "git://", "git+ssh://", "git+https://", "git@",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}
