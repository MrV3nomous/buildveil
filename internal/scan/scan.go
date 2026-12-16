package scan

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/ignore"
	"github.com/MrV3nomous/buildveil/internal/secret"
)

type Options struct {
	Root         string
	Dockerfile   string
	MaxFileBytes int64
}

type Finding struct {
	Path     string `json:"path"`
	Line     int    `json:"line,omitempty"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
}

type Result struct {
	Root              string    `json:"root"`
	Dockerfile        string    `json:"dockerfile"`
	IgnoreFile        string    `json:"ignore_file"`
	FilesInspected    int       `json:"files_inspected"`
	FilesSkipped      int       `json:"files_skipped"`
	DirectoriesPruned int       `json:"directories_pruned"`
	Findings          []Finding `json:"findings"`
}

func Run(options Options) (Result, error) {
	if options.Root == "" {
		options.Root = "."
	}
	if options.Dockerfile == "" {
		options.Dockerfile = "Dockerfile"
	}
	if options.MaxFileBytes <= 0 {
		return Result{}, fmt.Errorf("max-file-size must be greater than zero")
	}
	root, err := filepath.Abs(options.Root)
	if err != nil {
		return Result{}, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return Result{}, err
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("build context must be a directory")
	}
	dockerfile := filepath.Clean(options.Dockerfile)
	if filepath.IsAbs(dockerfile) || dockerfile == ".." || strings.HasPrefix(dockerfile, ".."+string(filepath.Separator)) {
		return Result{}, fmt.Errorf("dockerfile must be inside the build context")
	}
	dockerfile = filepath.ToSlash(dockerfile)
	ignoreName := ".dockerignore"
	ignorePath := filepath.Join(root, ignoreName)
	customIgnore := dockerfile + ".dockerignore"
	if _, statErr := os.Stat(filepath.Join(root, filepath.FromSlash(customIgnore))); statErr == nil {
		ignoreName = customIgnore
		ignorePath = filepath.Join(root, filepath.FromSlash(customIgnore))
	} else if !os.IsNotExist(statErr) {
		return Result{}, statErr
	}
	patterns, err := ignore.Load(ignorePath)
	if err != nil {
		return Result{}, err
	}
	result := Result{Root: root, Dockerfile: dockerfile, IgnoreFile: ignoreName, Findings: []Finding{}}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if entry.Type()&os.ModeSymlink != 0 {
			result.FilesSkipped++
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ignored, _ := patterns.Match(rel, entry.IsDir()); ignored {
			if entry.IsDir() {
				result.DirectoriesPruned++
				return filepath.SkipDir
			}
			result.FilesSkipped++
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if rel == ".dockerignore" || rel == dockerfile || rel == customIgnore {
			return nil
		}
		fileInfo, statErr := entry.Info()
		if statErr != nil {
			return statErr
		}
		if !fileInfo.Mode().IsRegular() || fileInfo.Size() > options.MaxFileBytes {
			result.FilesSkipped++
			return nil
		}
		findings := make([]Finding, 0)
		for _, match := range secret.DetectPath(rel) {
			findings = append(findings, Finding{Path: rel, Rule: match.Rule, Severity: match.Severity})
		}
		contentFindings, scanErr := scanFile(root, rel, options.MaxFileBytes)
		findings = append(findings, contentFindings...)
		if scanErr != nil {
			return scanErr
		}
		result.FilesInspected++
		result.Findings = append(result.Findings, findings...)
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	if dockerfileErr := validateContextFile(root, dockerfile); dockerfileErr == nil {
		findings, scanErr := scanFile(root, dockerfile, options.MaxFileBytes)
		if scanErr != nil {
			return Result{}, fmt.Errorf("scan Dockerfile: %w", scanErr)
		}
		result.FilesInspected++
		for _, match := range secret.DetectPath(dockerfile) {
			result.Findings = append(result.Findings, Finding{Path: dockerfile, Rule: match.Rule, Severity: match.Severity})
		}
		result.Findings = append(result.Findings, findings...)
	} else {
		return Result{}, fmt.Errorf("Dockerfile is not a safe regular file: %w", dockerfileErr)
	}
	sort.Slice(result.Findings, func(left, right int) bool {
		first := result.Findings[left]
		second := result.Findings[right]
		if first.Path != second.Path {
			return first.Path < second.Path
		}
		if first.Line != second.Line {
			return first.Line < second.Line
		}
		return first.Rule < second.Rule
	})
	return result, nil
}

func validateContextFile(root, rel string) error {
	current := root
	parts := strings.Split(filepath.FromSlash(rel), string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symbolic links are not scanned")
		}
		if index < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("Dockerfile parent is not a directory")
		}
		if index == len(parts)-1 && !info.Mode().IsRegular() {
			return fmt.Errorf("Dockerfile is not a regular file")
		}
	}
	return nil
}

func scanFile(root, rel string, maxBytes int64) ([]Finding, error) {
	file, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	findings := make([]Finding, 0)
	lineNumber := 0
	var consumed int64
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			lineNumber++
			consumed += int64(len(line))
			if consumed > maxBytes {
				return nil, fmt.Errorf("%s exceeded scan limit while reading", rel)
			}
			for _, match := range secret.Detect(line) {
				findings = append(findings, Finding{Path: rel, Line: lineNumber, Rule: match.Rule, Severity: match.Severity})
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return nil, readErr
		}
	}
	return findings, nil
}
