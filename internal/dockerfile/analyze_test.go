package dockerfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCopyFormsAndContinuations(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Dockerfile")
	content := "FROM alpine AS build\nCOPY --chown=1000:1000 src/ \\\n  /app/src/\nCOPY [\"config.json\", \"/app/config.json\"]\nCOPY --from=build /out /app/out\nADD https://example.com/archive.tar.gz /tmp/\n"
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	instructions, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(instructions) != 5 {
		t.Fatalf("expected 5 instructions, got %d: %#v", len(instructions), instructions)
	}
	if instructions[1].Line != 2 || instructions[1].Name != "COPY" || instructions[1].Args[0] != "--chown=1000:1000" {
		t.Fatalf("unexpected continued COPY instruction: %#v", instructions[1])
	}
}

func TestCheckSourcesDistinguishesIncludedExcludedMissingAndExternal(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{"src/", "/app/"}},
		{Name: "COPY", Line: 2, Args: []string{"private/key.pem", "/key.pem"}},
		{Name: "COPY", Line: 3, Args: []string{"missing.txt", "/missing"}},
		{Name: "COPY", Line: 4, Args: []string{"--from=build", "/out", "/app"}},
		{Name: "ADD", Line: 5, Args: []string{"https://example.com/a.tgz", "/tmp"}},
	}
	checks := CheckSources(instructions, map[string]bool{"src/": true, "src/main.go": true}, map[string]bool{"private/": true, "private/key.pem": true})
	if len(checks) != 5 {
		t.Fatalf("expected 5 source checks including unresolved stage sources, got %#v", checks)
	}
	want := []string{"OK", "EXCLUDED", "MISSING", "UNCHECKED", "UNCHECKED"}
	for index := range want {
		if checks[index].Status != want[index] {
			t.Fatalf("check %d: expected %s, got %#v", index, want[index], checks[index])
		}
	}
}

func TestCheckSourcesRejectsBuildMetadata(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{"Dockerfile", "/Dockerfile"}},
		{Name: "ADD", Line: 2, Args: []string{".dockerignore", "/.dockerignore"}},
		{Name: "COPY", Line: 3, Args: []string{"app.txt", "/app.txt"}},
	}
	files := map[string]bool{
		"Dockerfile":    true,
		".dockerignore": true,
		"app.txt":       true,
	}
	metadata := map[string]bool{
		"Dockerfile":    true,
		".dockerignore": true,
	}
	checks := CheckSourcesWithMetadata(instructions, files, nil, metadata)
	want := []string{"METADATA", "METADATA", "OK"}
	if len(checks) != len(want) {
		t.Fatalf("expected %d checks, got %#v", len(want), checks)
	}
	for index, status := range want {
		if checks[index].Status != status {
			t.Errorf("check %d: expected %s, got %#v", index, status, checks[index])
		}
		if status == "METADATA" && checks[index].Reason == "" {
			t.Errorf("check %d: expected metadata explanation", index)
		}
	}
}

func TestCheckSourcesRecognizesCustomDockerfileMetadata(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{"build.Dockerfile", "/Dockerfile"}},
		{Name: "ADD", Line: 2, Args: []string{"build.Dockerfile.dockerignore", "/ignore"}},
		{Name: "COPY", Line: 3, Args: []string{"Dockerfile", "/ordinary-Dockerfile"}},
	}
	files := map[string]bool{
		"build.Dockerfile":              true,
		"build.Dockerfile.dockerignore": true,
		"Dockerfile":                    true,
	}
	metadata := map[string]bool{
		"build.Dockerfile":              true,
		"build.Dockerfile.dockerignore": true,
		".dockerignore":                 true,
	}
	checks := CheckSourcesWithMetadata(instructions, files, nil, metadata)
	want := []string{"METADATA", "METADATA", "OK"}
	if len(checks) != len(want) {
		t.Fatalf("expected %d checks, got %#v", len(want), checks)
	}
	for index, status := range want {
		if checks[index].Status != status {
			t.Errorf("check %d: expected %s, got %#v", index, status, checks[index])
		}
	}
}

func TestCheckSourcesAllowsWildcardWhenOrdinaryFilesMatch(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{"*", "/app/"}},
	}
	files := map[string]bool{
		"Dockerfile":    true,
		".dockerignore": true,
		"app.txt":       true,
	}
	metadata := map[string]bool{
		"Dockerfile":    true,
		".dockerignore": true,
	}
	checks := CheckSourcesWithMetadata(instructions, files, nil, metadata)
	if len(checks) != 1 || checks[0].Status != "OK" {
		t.Fatalf("expected wildcard source to resolve through ordinary files, got %#v", checks)
	}
}

func TestDockerfileAnalysisFindsCommonSecurityAndQualityIssues(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Dockerfile")
	content := "FROM alpine:latest\nARG API_TOKEN=example-value-123456\nRUN apt-get update\nADD file.tar /app/\n"
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	diagnostics, err := Analyze(file)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, diagnostic := range diagnostics {
		found[diagnostic.Rule] = true
	}
	for _, rule := range []string{"BVF-BASE-001", "BVF-SECRET-001", "BVF-APT-001", "BVF-ADD-001", "BVF-USER-001", "BVF-HEALTHCHECK-001"} {
		if !found[rule] {
			t.Errorf("missing diagnostic %s", rule)
		}
	}
}

func TestAnalyzeInstructionsHandlesFromPlatformAndPinnedLatestImage(t *testing.T) {
	instructions, err := ParseContent("FROM --platform=linux/amd64 nginx:latest AS base\nFROM registry.example:5000/team/app:latest@sha256:abc AS final\nUSER 1000:1000\nHEALTHCHECK NONE\n")
	if err != nil {
		t.Fatal(err)
	}
	diagnostics := AnalyzeInstructions(instructions)
	latestCount := 0
	userCount := 0
	healthCount := 0
	for _, item := range diagnostics {
		switch item.Rule {
		case "BVF-BASE-001":
			latestCount++
		case "BVF-USER-001":
			userCount++
		case "BVF-HEALTHCHECK-001":
			healthCount++
		}
	}
	if latestCount != 1 || userCount != 0 || healthCount != 1 {
		t.Fatalf("unexpected Dockerfile diagnostics: %#v", diagnostics)
	}
}

func TestAnalyzeInstructionsDoesNotDuplicateAddFinding(t *testing.T) {
	instructions, err := ParseContent("FROM scratch\nADD archive.tar /app/\n")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, item := range AnalyzeInstructions(instructions) {
		if item.Rule == "BVF-ADD-001" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one ADD recommendation, got %d", count)
	}
}

func TestCheckSourcesRecognizesContextRootDot(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{".", "/app"}},
		{Name: "ADD", Line: 2, Args: []string{"./", "/backup"}},
	}
	files := map[string]bool{
		"Dockerfile":      true,
		"app/main.go":     true,
		"assets/logo.svg": true,
	}
	checks := CheckSources(instructions, files, nil)
	if len(checks) != 2 {
		t.Fatalf("expected two context-root source checks, got %#v", checks)
	}
	for _, check := range checks {
		if check.Status != "OK" {
			t.Errorf("COPY/ADD of context root should match the context inventory: %#v", check)
		}
	}
}

func TestParseSupportsBacktickEscapeDirectiveAndWindowsPaths(t *testing.T) {
	content := "# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN echo hello `\n  && echo world\nCOPY C:\\app\\file.txt C:\\dest\\\n"
	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(instructions) != 3 {
		t.Fatalf("expected three instructions, got %#v", instructions)
	}
	if instructions[1].Name != "RUN" || !strings.Contains(strings.Join(instructions[1].Args, " "), "echo world") {
		t.Fatalf("backtick continuation was not combined: %#v", instructions[1])
	}
	if instructions[2].Name != "COPY" || len(instructions[2].Args) != 2 || instructions[2].Args[0] != `C:\app\file.txt` || instructions[2].Args[1] != `C:\dest\` {
		t.Fatalf("Windows paths were not preserved with backtick escape mode: %#v", instructions[2])
	}
}

func TestAnalyzeInstructionsInheritsUserHealthcheckAndWorkdirFromStage(t *testing.T) {
	instructions, err := ParseContent("FROM alpine AS base\nUSER 1000:1000\nWORKDIR /app\nHEALTHCHECK CMD true\nFROM base AS final\nRUN cd child\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range AnalyzeInstructions(instructions) {
		if diagnostic.Rule == "BVF-USER-001" || diagnostic.Rule == "BVF-HEALTHCHECK-001" || diagnostic.Rule == "BVF-WORKDIR-001" {
			t.Fatalf("final stage should inherit base image configuration, unexpected diagnostic: %#v", diagnostic)
		}
	}
}

func TestAnalyzeInstructionsDoesNotTrustVariableExpandedUser(t *testing.T) {
	instructions, err := ParseContent("FROM alpine\nUSER ${APP_USER}\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range AnalyzeInstructions(instructions) {
		if diagnostic.Rule == "BVF-USER-001" {
			return
		}
	}
	t.Fatal("expected unresolved USER expansion to be treated as not proven non-root")
}

func TestParseRejectsDanglingLineContinuation(t *testing.T) {
	for _, input := range []string{
		"FROM alpine\\\n",
		"# escape=`\nFROM alpine `\n",
	} {
		if _, err := ParseContent(input); err == nil {
			t.Errorf("expected dangling line continuation to be rejected for %q", input)
		}
	}
}

func TestParserDirectiveMustPrecedeOrdinaryComments(t *testing.T) {
	content := "# ordinary comment\n# escape=`\nFROM scratch\nRUN echo one `\n  && echo two\n"
	if got, err := dockerfileEscapeCharacter(content); err != nil || got != '\\' {
		t.Fatalf("ordinary comment must end parser-directive scanning; got escape %q, err=%v", got, err)
	}
}

func TestParseRejectsMalformedInstructionLine(t *testing.T) {
	if _, err := ParseContent("FROM scratch\n&& echo invalid\n"); err == nil {
		t.Fatal("expected malformed Dockerfile instruction to be rejected")
	}
}

func TestParseSupportsRunAndCopyHeredocs(t *testing.T) {
	content := "FROM scratch\nRUN <<EOF\necho secret=abcdefghijk\nEOF\nCOPY <<-PAYLOAD /app/message.txt\n\tmessage body\n\tPAYLOAD\nCOPY app.txt /app/app.txt\n"
	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(instructions) != 4 {
		t.Fatalf("expected four instructions with heredoc bodies excluded, got %#v", instructions)
	}
	files := map[string]bool{"Dockerfile": true, "app.txt": true}
	checks := CheckSources(instructions, files, nil)
	if len(checks) != 1 || checks[0].Source != "app.txt" || checks[0].Status != "OK" {
		t.Fatalf("heredoc payload must not be treated as a context source: %#v", checks)
	}
}

func TestParseRejectsUnterminatedHeredoc(t *testing.T) {
	if _, err := ParseContent("FROM scratch\nRUN <<EOF\necho never closed\n"); err == nil {
		t.Fatal("expected unterminated heredoc to be rejected")
	}
}

func TestParseRejectsInvalidEscapeDirective(t *testing.T) {
	if _, err := ParseContent("# escape=not-an-escape\nFROM scratch\n"); err == nil {
		t.Fatal("expected invalid escape parser directive to be rejected")
	}
}

func TestCheckSourcesRecognizesPrunedIgnoredParentDirectory(t *testing.T) {
	instructions := []Instruction{
		{Name: "COPY", Line: 1, Args: []string{"private/key.pem", "/key.pem"}},
	}
	checks := CheckSources(instructions, map[string]bool{}, map[string]bool{"private/": true})
	if len(checks) != 1 || checks[0].Status != "EXCLUDED" {
		t.Fatalf("source under a pruned ignored parent must be EXCLUDED, got %#v", checks)
	}
}

func TestCheckSourcesRecognizesCaseInsensitiveAndGitRemoteSources(t *testing.T) {
	instructions := []Instruction{
		{Name: "ADD", Line: 1, Args: []string{"HTTPS://example.com/file.tar", "/tmp/file.tar"}},
		{Name: "ADD", Line: 2, Args: []string{"SSH://git@example.com/repo.git", "/src"}},
		{Name: "ADD", Line: 3, Args: []string{"git://example.com/repo.git", "/src"}},
	}
	checks := CheckSources(instructions, map[string]bool{}, nil)
	if len(checks) != 3 {
		t.Fatalf("expected three remote-source checks, got %#v", checks)
	}
	for index, check := range checks {
		if check.Status != "UNCHECKED" {
			t.Errorf("check %d: expected UNCHECKED, got %#v", index, check)
		}
	}
}

func TestParseSupportsJSONFormAfterCopyFlags(t *testing.T) {
	content := `FROM scratch
COPY --chmod=755 ["file name.txt", "/app/file name.txt"]
`

	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(instructions) != 2 {
		t.Fatalf("expected two instructions, got %#v", instructions)
	}

	want := []string{
		"--chmod=755",
		"file name.txt",
		"/app/file name.txt",
	}

	got := instructions[1].Args
	if len(got) != len(want) {
		t.Fatalf("expected args %#v, got %#v", want, got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("argument %d: expected %q, got %q", index, want[index], got[index])
		}
	}
}

func TestCheckSourcesReportsFromSourcesAsUnchecked(t *testing.T) {
	instructions := []Instruction{
		{
			Name: "COPY",
			Line: 1,
			Args: []string{"--from=build", "/out/app", "/usr/local/bin/app"},
		},
		{
			Name: "COPY",
			Line: 2,
			Args: []string{"--from", "assets", "logo.svg", "/app/logo.svg"},
		},
		{
			Name: "COPY",
			Line: 3,
			Args: []string{"--from=nginx:latest", "/etc/nginx/nginx.conf", "/nginx.conf"},
		},
	}

	checks := CheckSources(
		instructions,
		map[string]bool{"README.md": true},
		nil,
	)

	wantSources := []string{
		"/out/app",
		"logo.svg",
		"/etc/nginx/nginx.conf",
	}

	if len(checks) != len(wantSources) {
		t.Fatalf("expected %d source checks, got %#v", len(wantSources), checks)
	}

	for index, check := range checks {
		if check.Source != wantSources[index] {
			t.Errorf("check %d: expected source %q, got %q", index, wantSources[index], check.Source)
		}
		if check.Status != "UNCHECKED" {
			t.Errorf("check %d: expected UNCHECKED, got %#v", index, check)
		}
		if check.Reason == "" {
			t.Errorf("check %d: expected an explanation for the unresolved source", index)
		}
	}
}

func TestParseSupportsMultipleFlagsBeforeJSONForm(t *testing.T) {
	content := `FROM scratch
COPY --chown 1000:1000 --chmod=755 ["file name.txt", "/app/file name.txt"]
`

	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatal(err)
	}

	if len(instructions) != 2 {
		t.Fatalf("expected two instructions, got %#v", instructions)
	}

	want := []string{
		"--chown",
		"1000:1000",
		"--chmod=755",
		"file name.txt",
		"/app/file name.txt",
	}

	got := instructions[1].Args
	if len(got) != len(want) {
		t.Fatalf("expected args %#v, got %#v", want, got)
	}

	for index := range want {
		if got[index] != want[index] {
			t.Errorf("argument %d: expected %q, got %q", index, want[index], got[index])
		}
	}
}

func TestCheckSourcesHandlesSupportedCopyAndAddFlags(t *testing.T) {
	instructions := []Instruction{
		{
			Name: "COPY",
			Line: 1,
			Args: []string{
				"--chown", "1000:1000",
				"--chmod=755",
				"--link",
				"--exclude", "*.tmp",
				"--parents",
				"src/app.go",
				"config.json",
				"/app/",
			},
		},
		{
			Name: "ADD",
			Line: 2,
			Args: []string{
				"--keep-git-dir",
				"--checksum=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"--unpack=false",
				"--exclude", "*.md",
				"archive.tar",
				"/opt/",
			},
		},
	}

	files := map[string]bool{
		"src/app.go":  true,
		"config.json": true,
		"archive.tar": true,
	}

	checks := CheckSources(instructions, files, nil)

	wantSources := []string{
		"src/app.go",
		"config.json",
		"archive.tar",
	}

	if len(checks) != len(wantSources) {
		t.Fatalf("expected %d source checks, got %#v", len(wantSources), checks)
	}

	for index, check := range checks {
		if check.Source != wantSources[index] {
			t.Errorf("check %d: expected source %q, got %#v", index, wantSources[index], check)
		}
		if check.Status != "OK" {
			t.Errorf("check %d: expected OK, got %#v", index, check)
		}
	}
}

func TestCheckSourcesKeepsVariableExpandedSourcesUnchecked(t *testing.T) {
	instructions := []Instruction{
		{
			Name: "COPY",
			Line: 1,
			Args: []string{"$APP_SOURCE", "/app/"},
		},
		{
			Name: "COPY",
			Line: 2,
			Args: []string{"${APP_SOURCE}/config.json", "/app/"},
		},
		{
			Name: "ADD",
			Line: 3,
			Args: []string{"${ARCHIVE_URL}", "/tmp/"},
		},
	}

	checks := CheckSources(
		instructions,
		map[string]bool{"README.md": true},
		nil,
	)

	if len(checks) != 3 {
		t.Fatalf("expected three source checks, got %#v", checks)
	}

	for index, check := range checks {
		if check.Status != "UNCHECKED" {
			t.Errorf("check %d: variable-expanded source must remain UNCHECKED, got %#v", index, check)
		}
		if check.Reason == "" {
			t.Errorf("check %d: expected an explanation for unresolved variable expansion", index)
		}
	}
}

func TestCheckSourcesDoesNotTrustUnknownOrMalformedFlags(t *testing.T) {
	instructions := []Instruction{
		{
			Name: "COPY",
			Line: 1,
			Args: []string{"--future-option=true", "src.txt", "/app/src.txt"},
		},
		{
			Name: "COPY",
			Line: 2,
			Args: []string{"--chown=", "src.txt", "/app/src.txt"},
		},
		{
			Name: "COPY",
			Line: 3,
			Args: []string{"--link=perhaps", "src.txt", "/app/src.txt"},
		},
	}

	checks := CheckSources(
		instructions,
		map[string]bool{"src.txt": true},
		nil,
	)

	if len(checks) != len(instructions) {
		t.Fatalf("expected one unresolved check per unsupported instruction, got %#v", checks)
	}

	for index, check := range checks {
		if check.Status != "UNCHECKED" {
			t.Errorf("instruction %d: expected UNCHECKED, got %#v", index, check)
		}
		if check.Reason == "" {
			t.Errorf("instruction %d: expected an explanation for the unsupported or malformed flag", index)
		}
	}
}

func TestParseDoesNotMisinterpretBracketInRUNShellForm(t *testing.T) {
	content := `FROM scratch
RUN --mount=type=cache,target=/root/.cache printf '%s\n' '[cache]'
`

	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatalf("shell-form RUN with bracketed text should parse: %v", err)
	}

	if len(instructions) != 2 || instructions[1].Name != "RUN" {
		t.Fatalf("unexpected instructions: %#v", instructions)
	}
}

func TestParseSupportsJSONAfterExcludePatternWithBrackets(t *testing.T) {
	content := `FROM scratch
COPY --exclude '[a-z]*' ["file name.txt", "/app/file name.txt"]
`

	instructions, err := ParseContent(content)
	if err != nil {
		t.Fatalf("COPY with bracketed exclude pattern should parse: %v", err)
	}

	if len(instructions) != 2 {
		t.Fatalf("expected two instructions, got %#v", instructions)
	}

	want := []string{
		"--exclude",
		"[a-z]*",
		"file name.txt",
		"/app/file name.txt",
	}

	got := instructions[1].Args
	if len(got) != len(want) {
		t.Fatalf("expected args %#v, got %#v", want, got)
	}

	for index := range want {
		if got[index] != want[index] {
			t.Errorf("argument %d: expected %q, got %q", index, want[index], got[index])
		}
	}
}

func TestCheckSourcesRedactsCredentialBearingRemoteSources(t *testing.T) {
	credential := "synthetic-password-value"
	url := "https://synthetic-user:" + credential + "@registry.example/archive?access_token=short"
	checks := CheckSources(
		[]Instruction{{Name: "ADD", Line: 1, Args: []string{url, "/tmp/"}}},
		map[string]bool{},
		nil,
	)
	if len(checks) != 1 || checks[0].Status != "UNCHECKED" {
		t.Fatalf("expected one unresolved remote source check, got %#v", checks)
	}
	if strings.Contains(checks[0].Source, credential) || strings.Contains(checks[0].Source, "synthetic-user") || strings.Contains(checks[0].Source, "access_token=short") {
		t.Fatalf("credential-bearing source leaked into CopyCheck: %#v", checks[0])
	}
}

func TestCheckSourcesDoesNotEchoCredentialBearingFromReference(t *testing.T) {
	credential := "ghp_" + strings.Repeat("a", 30)
	checks := CheckSources(
		[]Instruction{{Name: "COPY", Line: 1, Args: []string{"--from=registry.example/" + credential, "/out", "/app"}}},
		map[string]bool{},
		nil,
	)
	if len(checks) != 1 || checks[0].Status != "UNCHECKED" {
		t.Fatalf("expected one unresolved stage source check, got %#v", checks)
	}
	if strings.Contains(checks[0].Reason, credential) || strings.Contains(checks[0].Source, credential) {
		t.Fatalf("credential-bearing --from reference leaked: %#v", checks[0])
	}
}

func TestAnalyzeInstructionsRedactsCredentialLikeStageAliases(t *testing.T) {
	alias := "ghp_" + strings.Repeat("a", 30)
	instructions := []Instruction{
		{Name: "FROM", Line: 1, Args: []string{"scratch", "AS", alias}},
		{Name: "FROM", Line: 2, Args: []string{"scratch", "AS", alias}},
	}
	diagnostics := AnalyzeInstructions(instructions)
	for _, diagnostic := range diagnostics {
		if diagnostic.Rule == "BVF-STAGE-001" {
			if strings.Contains(diagnostic.Message, alias) || !strings.Contains(diagnostic.Message, "[REDACTED]") {
				t.Fatalf("credential-like stage alias leaked through a diagnostic: %#v", diagnostic)
			}
			return
		}
	}
	t.Fatalf("expected duplicate-stage diagnostic: %#v", diagnostics)
}
