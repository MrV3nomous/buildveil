package scan

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/dockerfile"
	"github.com/MrV3nomous/buildveil/internal/ignore"
	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/secret"
)

const (
	maxInventoryEntries          = 250000
	maxDirectoryDepth            = 256
	maxFileInspectionBytes int64 = 64 << 20
)

type Options struct {
	Root                   string
	Dockerfile             string
	MaxFileBytes           int64
	MaxContextBytes        int64
	MaxContextFiles        int
	Top                    int
	IncludeExcluded        bool
	ContextOnly            bool
	IgnoreContents         *string
	TrackPrunedDirectories bool
}

type Finding struct {
	Path        string `json:"path"`
	Line        int    `json:"line,omitempty"`
	Rule        string `json:"rule"`
	Severity    string `json:"severity"`
	Message     string `json:"message,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Suppressed  bool   `json:"suppressed,omitempty"`
}

type FileEntry struct {
	Path           string            `json:"path"`
	Type           string            `json:"type"`
	Included       bool              `json:"included"`
	Metadata       bool              `json:"metadata,omitempty"`
	Size           int64             `json:"size"`
	Decision       *ignore.Decision  `json:"decision,omitempty"`
	MatchingRules  []ignore.Decision `json:"matching_rules,omitempty"`
	Inspected      bool              `json:"inspected"`
	InspectionNote string            `json:"inspection_note,omitempty"`
	// SourceInfo is an in-process inventory snapshot used by subsequent rooted
	// operations (for example Trivy staging). It is deliberately omitted from JSON.
	SourceInfo os.FileInfo `json:"-"`
}

type LargestEntry struct {
	Path  string `json:"path"`
	Files int    `json:"files,omitempty"`
	Bytes int64  `json:"bytes"`
}

type CopyCheck struct {
	Line        int    `json:"line"`
	Instruction string `json:"instruction"`
	Source      string `json:"source"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
}

type Summary struct {
	IncludedFiles        int            `json:"included_files"`
	ExcludedFiles        int            `json:"excluded_files"`
	IncludedBytes        int64          `json:"included_bytes"`
	ExcludedBytes        int64          `json:"excluded_bytes"`
	FilesInspected       int            `json:"files_inspected"`
	FilesSkipped         int            `json:"files_skipped"`
	DirectoriesPruned    int            `json:"ignored_directories"`
	Incomplete           bool           `json:"incomplete"`
	LargestFiles         []LargestEntry `json:"largest_files"`
	LargestDirectories   []LargestEntry `json:"largest_directories"`
	ContextLimitExceeded bool           `json:"context_limit_exceeded"`
}

type Result struct {
	FilesInspected    int                     `json:"-"`
	FilesSkipped      int                     `json:"-"`
	DirectoriesPruned int                     `json:"-"`
	SchemaVersion     string                  `json:"schema_version"`
	Root              string                  `json:"root"`
	Dockerfile        string                  `json:"dockerfile"`
	IgnoreFile        string                  `json:"ignore_file"`
	Summary           Summary                 `json:"summary"`
	Files             []FileEntry             `json:"files"`
	CopyChecks        []CopyCheck             `json:"copy_checks"`
	Findings          []Finding               `json:"findings"`
	Diagnostics       []dockerfile.Diagnostic `json:"dockerfile_diagnostics"`
	// RootInfo and IgnoreInfo are in-process snapshots used to bind remediation
	// to the exact context and ignore file inspected by this scan.
	RootInfo          os.FileInfo `json:"-"`
	IgnoreInfo        os.FileInfo `json:"-"`
	IgnoreDigest      []byte      `json:"-"`
	PrunedDirectories []string    `json:"-"`
}

func Run(options Options) (Result, error) {
	return runWithInventoryLimit(options, maxInventoryEntries)
}

func runWithInventoryLimit(options Options, inventoryEntryLimit int) (Result, error) {
	return runWithScanLimits(options, inventoryEntryLimit, maxDirectoryDepth)
}

func runWithScanLimits(options Options, inventoryEntryLimit, directoryDepthLimit int) (Result, error) {
	if inventoryEntryLimit <= 0 {
		return Result{}, fmt.Errorf("inventory entry limit must be greater than zero")
	}
	if directoryDepthLimit <= 0 {
		return Result{}, fmt.Errorf("maximum directory depth must be greater than zero")
	}
	if options.Root == "" {
		options.Root = "."
	}
	if options.Dockerfile == "" {
		options.Dockerfile = "Dockerfile"
	}
	if options.MaxFileBytes <= 0 {
		return Result{}, fmt.Errorf("max-file-size must be greater than zero")
	}
	if options.MaxFileBytes > maxFileInspectionBytes {
		return Result{}, fmt.Errorf("max-file-size cannot exceed %d bytes (64 MiB)", maxFileInspectionBytes)
	}
	if options.MaxContextBytes < 0 || options.MaxContextFiles < 0 {
		return Result{}, fmt.Errorf("context resource limits cannot be negative")
	}
	if options.Top <= 0 {
		options.Top = 10
	}
	root, err := filepath.Abs(options.Root)
	if err != nil {
		return Result{}, err
	}
	root, err = safeio.ResolveDirectoryPath(root)
	if err != nil {
		return Result{}, fmt.Errorf("build context must be a real directory and not itself a symlink: %w", err)
	}
	rootFS, err := safeio.OpenDirectoryRoot(root)
	if err != nil {
		return Result{}, fmt.Errorf("open build context as a rooted filesystem: %w", err)
	}
	defer rootFS.Close()
	rootInfo, err := rootFS.Stat(".")
	if err != nil {
		return Result{}, fmt.Errorf("stat rooted build context: %w", err)
	}
	dockerfilePath := filepath.Clean(options.Dockerfile)
	if options.ContextOnly {
		dockerfilePath = ""
	}
	if !options.ContextOnly && (filepath.IsAbs(dockerfilePath) || dockerfilePath == ".." || strings.HasPrefix(dockerfilePath, ".."+string(filepath.Separator))) {
		return Result{}, fmt.Errorf("dockerfile must be inside the build context")
	}
	dockerfilePath = filepath.ToSlash(dockerfilePath)
	activeIgnore := ".dockerignore"
	customIgnore := ""
	if !options.ContextOnly {
		customIgnore = dockerfilePath + ".dockerignore"
	}
	if customIgnore != "" {
		customInfo, statErr := safeio.LstatBeneathNoSymlinkParents(rootFS, customIgnore)
		if statErr == nil {
			if customInfo.Mode()&os.ModeSymlink != 0 || !customInfo.Mode().IsRegular() {
				return Result{}, fmt.Errorf("Dockerfile-specific ignore file is not a safe regular file")
			}
			activeIgnore = customIgnore
		} else if !os.IsNotExist(statErr) {
			return Result{}, statErr
		}
	}
	activeIgnoreInfo, ignoreStatErr := safeio.LstatBeneathNoSymlinkParents(rootFS, activeIgnore)
	activeIgnoreExists := ignoreStatErr == nil
	if ignoreStatErr != nil && !os.IsNotExist(ignoreStatErr) {
		return Result{}, ignoreStatErr
	}
	if activeIgnoreExists && (activeIgnoreInfo.Mode()&os.ModeSymlink != 0 || !activeIgnoreInfo.Mode().IsRegular()) {
		return Result{}, fmt.Errorf("effective ignore file is not a safe regular file")
	}
	var matcher ignore.Matcher
	var activeIgnoreData []byte
	if options.IgnoreContents != nil {
		matcher, err = ignore.Parse(*options.IgnoreContents)
		if err == nil && activeIgnoreExists {
			// Even when evaluating proposed contents, retain and verify the actual
			// on-disk ignore-file snapshot so a concurrent change cannot make the
			// current/proposed comparison refer to different project states.
			activeIgnoreData, err = safeio.ReadRegularFileAt(rootFS, activeIgnore, activeIgnoreInfo, 1<<20)
		}
	} else if activeIgnoreExists {
		activeIgnoreData, err = safeio.ReadRegularFileAt(rootFS, activeIgnore, activeIgnoreInfo, 1<<20)
		if err == nil {
			matcher, err = ignore.Parse(string(activeIgnoreData))
		}
	}
	if err != nil {
		return Result{}, err
	}
	var ignoreDigest []byte
	if activeIgnoreExists {
		digest := sha256.Sum256(activeIgnoreData)
		ignoreDigest = append([]byte(nil), digest[:]...)
	}
	result := Result{
		SchemaVersion: "1.0",
		Root:          root,
		Dockerfile:    dockerfilePath,
		IgnoreFile:    activeIgnore,
		RootInfo:      rootInfo,
		IgnoreInfo:    activeIgnoreInfo,
		IgnoreDigest:  ignoreDigest,
		Files:         make([]FileEntry, 0),
		CopyChecks:    make([]CopyCheck, 0),
		Findings:      make([]Finding, 0),
		Diagnostics:   make([]dockerfile.Diagnostic, 0),
	}
	includedPaths := make(map[string]bool)
	ignoredPaths := make(map[string]bool)
	directoryStats := make(map[string]*LargestEntry)
	var inventoryErr error
	var dockerfileInventoryInfo os.FileInfo
	contextBudgetExceeded := false
	inventoryLimitExceeded := false
	visitedEntries := 0
	walkErr := walkDirectoryBoundedWithDepth(rootFS, directoryDepthLimit, func(relative string, parentRoot *os.Root, baseName string, fileInfo os.FileInfo) error {
		if relative == dockerfilePath {
			dockerfileInventoryInfo = fileInfo
		}
		visitedEntries++
		if visitedEntries > inventoryEntryLimit {
			inventoryLimitExceeded = true
			result.Summary.Incomplete = true
			result.Summary.ContextLimitExceeded = true
			result.Summary.FilesSkipped++
			return filepath.SkipAll
		}
		if fileInfo.Mode()&os.ModeSymlink != 0 {
			ignored, decisions := matcher.Explain(relative, false)
			entrySize := fileInfo.Size()
			fileEntry := FileEntry{Path: relative, Type: "symlink", Included: !ignored, Size: entrySize, MatchingRules: decisions, InspectionNote: "Symbolic link target was not followed or content-scanned."}
			if len(decisions) > 0 {
				last := decisions[len(decisions)-1]
				fileEntry.Decision = &last
			}
			if ignored {
				result.Summary.ExcludedFiles++
				result.Summary.ExcludedBytes += entrySize
				ignoredPaths[relative] = true
			} else {
				result.Summary.IncludedFiles++
				result.Summary.IncludedBytes += entrySize
				result.Summary.FilesSkipped++
				result.Summary.Incomplete = true
				includedPaths[relative] = true
				result.Findings = append(result.Findings, newFinding(relative, 0, "scan-skipped-symlink", "warning", "Included symbolic link was not followed or content-scanned."))
				for _, match := range secret.DetectPath(relative) {
					result.Findings = append(result.Findings, newFinding(relative, 0, match.Rule, match.Severity, "Sensitive-looking symbolic-link path is included in the build context."))
				}
			}
			result.Files = append(result.Files, fileEntry)
			if !ignored && exceedsContextBudget(options, result.Summary) {
				contextBudgetExceeded = true
				result.Summary.ContextLimitExceeded = true
				result.Summary.Incomplete = true
				return filepath.SkipAll
			}
			return nil
		}
		if fileInfo.IsDir() {
			ignored, decisions := matcher.Explain(relative, true)
			fileEntry := FileEntry{Path: relative + "/", Type: "directory", Included: !ignored, MatchingRules: decisions}
			if len(decisions) > 0 {
				last := decisions[len(decisions)-1]
				fileEntry.Decision = &last
			}
			result.Files = append(result.Files, fileEntry)
			if ignored {
				ignoredPaths[relative+"/"] = true
				metadataBelow := dockerfilePath != "" && strings.HasPrefix(dockerfilePath, relative+"/")
				metadataBelow = metadataBelow || (customIgnore != "" && strings.HasPrefix(customIgnore, relative+"/"))
				if !metadataBelow && !matcher.MayReincludeBelow(relative) {
					result.Summary.DirectoriesPruned++
					if options.TrackPrunedDirectories {
						result.PrunedDirectories = append(result.PrunedDirectories, relative)
					}
					return filepath.SkipDir
				}
			} else {
				includedPaths[relative+"/"] = true
			}
			return nil
		}
		ignored, decisions := matcher.Explain(relative, false)
		metadata := relative == ".dockerignore" || relative == activeIgnore || (dockerfilePath != "" && (relative == dockerfilePath || relative == customIgnore))
		included := !ignored || metadata
		if !fileInfo.Mode().IsRegular() {
			fileEntry := FileEntry{Path: relative, Type: "other", Included: included, Metadata: metadata, Size: fileInfo.Size(), MatchingRules: decisions, InspectionNote: "Non-regular filesystem entry was not inspected."}
			if len(decisions) > 0 {
				last := decisions[len(decisions)-1]
				fileEntry.Decision = &last
			}
			if included {
				result.Summary.FilesSkipped++
				result.Summary.Incomplete = true
				result.Summary.IncludedFiles++
				result.Summary.IncludedBytes += fileInfo.Size()
				includedPaths[relative] = true
				result.Findings = append(result.Findings, newFinding(relative, 0, "scan-skipped-nonregular", "warning", "A non-regular build-context entry was included but could not be safely inspected."))
				for _, match := range secret.DetectPath(relative) {
					result.Findings = append(result.Findings, newFinding(relative, 0, match.Rule, match.Severity, "Sensitive-looking non-regular path is included in the build context."))
				}
			} else {
				result.Summary.ExcludedFiles++
				result.Summary.ExcludedBytes += fileInfo.Size()
				ignoredPaths[relative] = true
			}
			result.Files = append(result.Files, fileEntry)
			if included && exceedsContextBudget(options, result.Summary) {
				contextBudgetExceeded = true
				result.Summary.ContextLimitExceeded = true
				result.Summary.Incomplete = true
				return filepath.SkipAll
			}
			return nil
		}
		fileEntry := FileEntry{Path: relative, Type: "file", Included: included, Metadata: metadata, Size: fileInfo.Size(), MatchingRules: decisions, SourceInfo: fileInfo}
		if len(decisions) > 0 {
			last := decisions[len(decisions)-1]
			fileEntry.Decision = &last
		}
		if included {
			result.Summary.IncludedFiles++
			result.Summary.IncludedBytes += fileInfo.Size()
			includedPaths[relative] = true
			updateDirectoryStats(directoryStats, relative, fileInfo.Size())
		} else {
			result.Summary.ExcludedFiles++
			result.Summary.ExcludedBytes += fileInfo.Size()
			ignoredPaths[relative] = true
		}
		ignoreMetadata := relative == ".dockerignore" || relative == activeIgnore || (customIgnore != "" && relative == customIgnore)
		inspectContent := included && (!metadata || ignoreMetadata)
		if included && exceedsContextBudget(options, result.Summary) {
			contextBudgetExceeded = true
			result.Summary.ContextLimitExceeded = true
			result.Summary.Incomplete = true
			fileEntry.InspectionNote = "Inventory stopped because the configured build-context budget was exceeded."
			if inspectContent && fileInfo.Size() <= options.MaxFileBytes {
				result.Summary.FilesSkipped++
			}
			result.Files = append(result.Files, fileEntry)
			return filepath.SkipAll
		}
		if !included && !options.IncludeExcluded {
			result.Files = append(result.Files, fileEntry)
			return nil
		}
		if included && !metadata {
			pathFindings := secret.DetectPath(relative)
			for _, match := range pathFindings {
				result.Findings = append(result.Findings, newFinding(relative, 0, match.Rule, match.Severity, "Sensitive-looking file path is included in the build context."))
			}
		}
		if inspectContent {
			if fileInfo.Size() > options.MaxFileBytes {
				fileEntry.InspectionNote = fmt.Sprintf("File exceeds the %d-byte content inspection limit.", options.MaxFileBytes)
				result.Summary.FilesSkipped++
				result.Summary.Incomplete = true
				result.Findings = append(result.Findings, newFinding(relative, 0, "scan-skipped-size-limit", "warning", "Included file was not inspected because it exceeds the configured per-file limit."))
			} else {
				contentFindings, scanErr := scanFile(parentRoot, baseName, fileInfo, options.MaxFileBytes)
				if scanErr != nil {
					inventoryErr = scanErr
					return scanErr
				}
				fileEntry.Inspected = true
				result.Summary.FilesInspected++
				result.Findings = append(result.Findings, contentFindings...)
			}
		}
		result.Files = append(result.Files, fileEntry)
		return nil
	})
	if walkErr != nil {
		if inventoryErr != nil {
			return Result{}, inventoryErr
		}
		return Result{}, walkErr
	}
	// The open Root keeps traversal contained even if its original pathname is
	// replaced. Before returning a result that names that pathname, verify it
	// still resolves to the exact directory snapshot that was scanned.
	verifiedRoot, rootVerifyErr := safeio.OpenDirectoryRoot(root)
	if rootVerifyErr != nil {
		return Result{}, fmt.Errorf("build context root changed during inventory: %w", rootVerifyErr)
	}
	verifiedRootInfo, rootStatErr := verifiedRoot.Stat(".")
	_ = verifiedRoot.Close()
	if rootStatErr != nil || !safeio.SameSnapshot(rootInfo, verifiedRootInfo) {
		return Result{}, fmt.Errorf("build context root changed during inventory")
	}
	verifiedIgnoreInfo, verifyIgnoreErr := safeio.LstatBeneathNoSymlinkParents(rootFS, activeIgnore)
	if activeIgnoreExists {
		if verifyIgnoreErr != nil || !safeio.SameSnapshot(activeIgnoreInfo, verifiedIgnoreInfo) {
			return Result{}, fmt.Errorf("effective Docker ignore file changed during context inventory")
		}
		verifiedData, readErr := safeio.ReadRegularFileAt(rootFS, activeIgnore, activeIgnoreInfo, 1<<20)
		if readErr != nil || !bytes.Equal(activeIgnoreData, verifiedData) {
			return Result{}, fmt.Errorf("effective Docker ignore file content changed during context inventory")
		}
	} else if verifyIgnoreErr == nil || !os.IsNotExist(verifyIgnoreErr) {
		return Result{}, fmt.Errorf("effective Docker ignore file appeared or became unverifiable during context inventory")
	}
	if contextBudgetExceeded {
		message := "Build-context inventory stopped because a configured resource budget was exceeded; this scan is incomplete."
		result.Findings = append(result.Findings, newFinding(".", 0, "context-budget-exceeded", "high", message))
	}
	if inventoryLimitExceeded {
		message := fmt.Sprintf("Build-context inventory exceeded the hard limit of %d filesystem entries; remaining entries were not inspected.", inventoryEntryLimit)
		result.Findings = append(result.Findings, newFinding(".", 0, "context-entry-limit-exceeded", "high", message))
	}
	result.Findings = append(result.Findings, auditIgnoreRules(activeIgnore, matcher, result.Files)...)
	result.Findings = append(result.Findings, contextHygieneFindings(result.Files, activeIgnoreExists)...)
	if !options.ContextOnly {
		dockerfileInfo, infoErr := validateContextFile(rootFS, dockerfilePath)
		if infoErr != nil {
			return Result{}, fmt.Errorf("Dockerfile is not a safe regular file: %w", infoErr)
		}
		if dockerfileInventoryInfo != nil && !safeio.SameSnapshot(dockerfileInventoryInfo, dockerfileInfo) {
			return Result{}, fmt.Errorf("selected Dockerfile changed after context inventory")
		}
		expectedDockerfile := dockerfileInventoryInfo
		if expectedDockerfile == nil {
			expectedDockerfile = dockerfileInfo
		}
		dockerfileData, readErr := safeio.ReadRegularFileAt(rootFS, dockerfilePath, expectedDockerfile, options.MaxFileBytes)
		if readErr != nil {
			return Result{}, fmt.Errorf("read selected Dockerfile safely: %w", readErr)
		}
		dockerfileFindings, scanErr := scanContent(dockerfilePath, dockerfileData)
		if scanErr != nil {
			return Result{}, fmt.Errorf("scan Dockerfile: %w", scanErr)
		}
		result.Summary.FilesInspected++
		result.Findings = append(result.Findings, dockerfileFindings...)
		for _, match := range secret.DetectPath(dockerfilePath) {
			result.Findings = append(result.Findings, newFinding(dockerfilePath, 0, match.Rule, match.Severity, "Selected Dockerfile has a sensitive-looking filename."))
		}
		for index := range result.Files {
			if result.Files[index].Path == dockerfilePath {
				result.Files[index].Inspected = true
			}
		}
		instructions, parseErr := dockerfile.ParseContent(string(dockerfileData))
		if parseErr != nil {
			return Result{}, parseErr
		}
		metadataPaths := map[string]bool{
			".dockerignore": true,
			activeIgnore:    true,
		}

		if dockerfilePath != "" {
			metadataPaths[dockerfilePath] = true
		}

		if customIgnore != "" {
			metadataPaths[customIgnore] = true
		}

		copyChecks := dockerfile.CheckSourcesWithMetadata(
			instructions,
			includedPaths,
			ignoredPaths,
			metadataPaths,
		)
		result.Findings = append(result.Findings, broadCopyFindings(dockerfilePath, instructions, result.Files)...)
		for _, check := range copyChecks {
			result.CopyChecks = append(result.CopyChecks, CopyCheck{Line: check.Line, Instruction: check.Instruction, Source: check.Source, Status: check.Status, Reason: check.Reason})
			switch check.Status {
			case "EXCLUDED", "MISSING", "METADATA":
				result.Findings = append(result.Findings, newFinding(dockerfilePath, check.Line, "dockerfile-source-"+strings.ToLower(check.Status), "high", check.Reason))
			case "UNCHECKED":
				result.Findings = append(result.Findings, newFinding(dockerfilePath, check.Line, "dockerfile-source-unchecked", "medium", check.Reason))
			}
		}
		diagnostics := dockerfile.AnalyzeInstructions(instructions)
		result.Diagnostics = diagnostics
		for _, diagnostic := range diagnostics {
			result.Findings = append(result.Findings, newFinding(dockerfilePath, diagnostic.Line, diagnostic.Rule, diagnostic.Severity, diagnostic.Message))
		}
	}
	if result.Summary.Incomplete {
		result.Findings = append(result.Findings, newFinding(".", 0, "scan-incomplete", "high", "One or more included context entries were not fully inspected."))
	}
	result.FilesInspected = result.Summary.FilesInspected
	result.FilesSkipped = result.Summary.FilesSkipped
	result.DirectoriesPruned = result.Summary.DirectoriesPruned
	result.Summary.LargestFiles = largestFiles(result.Files, options.Top)
	result.Summary.LargestDirectories = largestDirectories(directoryStats, options.Top)
	sort.Slice(result.Findings, func(i, j int) bool {
		left, right := result.Findings[i], result.Findings[j]
		if left.Path != right.Path {
			return left.Path < right.Path
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		return left.Rule < right.Rule
	})
	sort.Slice(result.Files, func(i, j int) bool { return result.Files[i].Path < result.Files[j].Path })
	return result, nil
}

// walkDirectoryBounded traverses through nested os.Root handles. Each directory
// frame owns a handle to the directory object that was enumerated; child lookups
// and reads are relative to that handle, not reconstructed absolute pathnames.
// The explicit stack bounds open handles by nesting depth, not sibling count.
func openVerifiedDirectory(parent *os.Root, name string, expected os.FileInfo) (*os.Root, *os.File, os.FileInfo, error) {
	before, err := safeio.LstatBeneathNoSymlinkParents(parent, name)
	if err != nil {
		return nil, nil, nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
		return nil, nil, nil, fmt.Errorf("%s is not a real directory", name)
	}
	if expected != nil && !safeio.SameSnapshot(expected, before) {
		return nil, nil, nil, fmt.Errorf("directory %s changed after it was inventoried", name)
	}
	childRoot, err := parent.OpenRoot(name)
	if err != nil {
		return nil, nil, nil, err
	}
	opened, err := childRoot.Stat(".")
	if err != nil {
		_ = childRoot.Close()
		return nil, nil, nil, err
	}
	after, err := safeio.LstatBeneathNoSymlinkParents(parent, name)
	if err != nil {
		_ = childRoot.Close()
		return nil, nil, nil, err
	}
	if after.Mode()&os.ModeSymlink != 0 || !after.IsDir() ||
		!safeio.SameSnapshot(before, opened) || !safeio.SameSnapshot(opened, after) {
		_ = childRoot.Close()
		return nil, nil, nil, fmt.Errorf("directory %s changed while it was being opened", name)
	}
	dirFile, err := childRoot.Open(".")
	if err != nil {
		_ = childRoot.Close()
		return nil, nil, nil, err
	}
	fileInfo, err := dirFile.Stat()
	if err != nil || !safeio.SameSnapshot(opened, fileInfo) {
		_ = dirFile.Close()
		_ = childRoot.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("directory %s changed while its handle was opened", name)
	}
	return childRoot, dirFile, opened, nil
}

func walkDirectoryBoundedWithDepth(root *os.Root, maxDirectoryDepth int, visit func(relative string, parent *os.Root, baseName string, info os.FileInfo) error) error {
	const readBatchSize = 128
	type directoryFrame struct {
		root    *os.Root
		file    *os.File
		path    string
		info    os.FileInfo
		entries []fs.DirEntry
		readErr error
		index   int
		owned   bool
		depth   int
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		return err
	}
	rootFile, err := root.Open(".")
	if err != nil {
		return err
	}
	rootFileInfo, err := rootFile.Stat()
	if err != nil {
		_ = rootFile.Close()
		return err
	}
	if !safeio.SameSnapshot(rootInfo, rootFileInfo) {
		_ = rootFile.Close()
		return fmt.Errorf("build context root changed while traversal was starting")
	}
	stack := []*directoryFrame{{root: root, file: rootFile, path: ".", info: rootInfo}}
	closeStack := func() {
		for index := len(stack) - 1; index >= 0; index-- {
			_ = stack[index].file.Close()
			if stack[index].owned {
				_ = stack[index].root.Close()
			}
		}
	}
	defer closeStack()

	for len(stack) > 0 {
		frame := stack[len(stack)-1]
		currentDirInfo, statErr := frame.root.Stat(".")
		if statErr != nil {
			return statErr
		}
		if !safeio.SameSnapshot(frame.info, currentDirInfo) {
			return fmt.Errorf("directory %s changed during traversal", frame.path)
		}

		if frame.index >= len(frame.entries) {
			if frame.readErr != nil {
				if frame.readErr != io.EOF {
					return frame.readErr
				}
				_ = frame.file.Close()
				if frame.owned {
					_ = frame.root.Close()
				}
				stack = stack[:len(stack)-1]
				continue
			}
			entries, readErr := frame.file.ReadDir(readBatchSize)
			frame.entries = entries
			frame.index = 0
			frame.readErr = readErr
			if len(entries) == 0 {
				continue
			}
		}

		entry := frame.entries[frame.index]
		frame.index++
		baseName := entry.Name()
		info, infoErr := safeio.LstatBeneathNoSymlinkParents(frame.root, baseName)
		if infoErr != nil {
			return infoErr
		}
		relative := baseName
		if frame.path != "." {
			relative = filepath.ToSlash(filepath.Join(frame.path, baseName))
		}

		visitErr := visit(relative, frame.root, baseName, info)
		if visitErr == filepath.SkipAll {
			return nil
		}
		if visitErr == filepath.SkipDir {
			continue
		}
		if visitErr != nil {
			return visitErr
		}
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if frame.depth >= maxDirectoryDepth {
				return fmt.Errorf("build context exceeds the maximum directory nesting depth of %d", maxDirectoryDepth)
			}
			childRoot, childFile, childInfo, openErr := openVerifiedDirectory(frame.root, baseName, info)
			if openErr != nil {
				return openErr
			}
			stack = append(stack, &directoryFrame{
				root:  childRoot,
				file:  childFile,
				path:  relative,
				info:  childInfo,
				owned: true,
				depth: frame.depth + 1,
			})
		}
	}
	return nil
}

func contextHygieneFindings(files []FileEntry, ignoreFileExists bool) []Finding {
	waste := map[string]string{
		".git": "medium", "node_modules": "medium", "vendor": "low", "__pycache__": "low",
		".terraform": "medium", ".venv": "low", "venv": "low", "coverage": "low",
		".next": "low", "dist": "low", "build": "low", "target": "low",
	}
	findings := make([]Finding, 0)
	risky := make([]FileEntry, 0)
	seenWaste := make(map[string]bool)
	for _, file := range files {
		if !file.Included || file.Metadata {
			continue
		}
		if file.Type == "file" || file.Type == "symlink" {
			if len(secret.DetectPath(file.Path)) > 0 {
				risky = append(risky, file)
			}
		}
		if file.Type != "directory" {
			continue
		}
		name := strings.TrimSuffix(file.Path, "/")
		parts := strings.Split(name, "/")
		for index, part := range parts {
			severity, exists := waste[part]
			if !exists {
				continue
			}
			wastePath := strings.Join(parts[:index+1], "/") + "/"
			if seenWaste[wastePath] {
				continue
			}
			seenWaste[wastePath] = true
			findings = append(findings, newFinding(wastePath, 0, "context-waste-directory", severity, "Common dependency, build or cache directory is included in the Docker build context."))
		}
	}
	if !ignoreFileExists && (len(risky) > 0 || len(seenWaste) > 0) {
		findings = append(findings, newFinding(".dockerignore", 0, "missing-dockerignore", "medium", "Risky or bulky paths are included, but no effective Docker ignore file exists."))
	}
	return findings
}

func broadCopyFindings(dockerfilePath string, instructions []dockerfile.Instruction, files []FileEntry) []Finding {
	risky := false
	critical := false
	for _, file := range files {
		if !file.Included || file.Metadata || file.Type == "directory" {
			continue
		}
		if len(secret.DetectPath(file.Path)) > 0 {
			risky = true
			critical = true
			break
		}
		for _, part := range strings.Split(file.Path, "/") {
			if part == ".git" || part == "node_modules" || part == ".terraform" || part == "vendor" {
				risky = true
			}
		}
	}
	if !risky {
		return nil
	}
	findings := make([]Finding, 0)
	for _, instruction := range instructions {
		if instruction.Name != "COPY" && instruction.Name != "ADD" {
			continue
		}
		args := append([]string{}, instruction.Args...)
		fromStage := false
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			flag := args[0]
			args = args[1:]
			key := strings.SplitN(flag, "=", 2)[0]
			if key == "--from" {
				fromStage = true
			}
			if !strings.Contains(flag, "=") && (key == "--from" || key == "--chown" || key == "--chmod" || key == "--exclude" || key == "--checksum") && len(args) > 0 {
				args = args[1:]
			}
		}
		if fromStage || len(args) < 2 || args[0] != "." && args[0] != "./" {
			continue
		}
		severity := "medium"
		message := "Broad COPY or ADD instruction may include risky dependency or build-context paths."
		if critical {
			severity = "high"
			message = "Broad COPY or ADD instruction can include sensitive-looking files from the build context."
		}
		findings = append(findings, newFinding(dockerfilePath, instruction.Line, "broad-copy-risk", severity, message))
	}
	return findings
}

func auditIgnoreRules(ignoreFile string, matcher ignore.Matcher, files []FileEntry) []Finding {
	matched := make(map[int]int, len(matcher.Rules))
	decided := make(map[int]int, len(matcher.Rules))
	for _, file := range files {
		for _, decision := range file.MatchingRules {
			matched[decision.Line]++
		}
		if file.Decision != nil {
			decided[file.Decision.Line]++
		}
	}
	findings := make([]Finding, 0)
	for _, rule := range matcher.Rules {
		if matched[rule.Line] == 0 {
			findings = append(findings, newFinding(ignoreFile, rule.Line, "ignore-unused-rule", "info", "Ignore rule did not match any path in the current context."))
			continue
		}
		if decided[rule.Line] == 0 {
			findings = append(findings, newFinding(ignoreFile, rule.Line, "ignore-shadowed-rule", "warning", "Ignore rule matched paths but never made the final include or exclude decision because later rules superseded it."))
		}
	}
	return findings
}

func newFinding(path string, line int, rule string, severity string, message string) Finding {
	value := fmt.Sprintf("%s\x00%d\x00%s", path, line, rule)
	sum := sha256.Sum256([]byte(value))
	return Finding{Path: path, Line: line, Rule: rule, Severity: severity, Message: message, Fingerprint: hex.EncodeToString(sum[:])}
}

func updateDirectoryStats(stats map[string]*LargestEntry, file string, size int64) {
	parts := strings.Split(file, "/")
	for index := range parts[:len(parts)-1] {
		directory := strings.Join(parts[:index+1], "/") + "/"
		entry := stats[directory]
		if entry == nil {
			entry = &LargestEntry{Path: directory}
			stats[directory] = entry
		}
		entry.Files++
		entry.Bytes += size
	}
}

func largestFiles(files []FileEntry, limit int) []LargestEntry {
	entries := make([]LargestEntry, 0)
	for _, file := range files {
		if file.Type == "file" && file.Included {
			entries = append(entries, LargestEntry{Path: file.Path, Bytes: file.Size})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Bytes == entries[j].Bytes {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Bytes > entries[j].Bytes
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

func largestDirectories(stats map[string]*LargestEntry, limit int) []LargestEntry {
	entries := make([]LargestEntry, 0, len(stats))
	for _, entry := range stats {
		entries = append(entries, *entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Bytes == entries[j].Bytes {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Bytes > entries[j].Bytes
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

func validateContextFile(root *os.Root, relative string) (os.FileInfo, error) {
	info, err := safeio.LstatBeneathNoSymlinkParents(root, relative)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symbolic links are not scanned")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file is not a regular file")
	}
	return info, nil
}

func exceedsContextBudget(options Options, summary Summary) bool {
	return (options.MaxContextBytes > 0 && summary.IncludedBytes > options.MaxContextBytes) ||
		(options.MaxContextFiles > 0 && summary.IncludedFiles > options.MaxContextFiles)
}

func scanFile(root *os.Root, relative string, expected os.FileInfo, maxBytes int64) ([]Finding, error) {
	data, err := safeio.ReadRegularFileAt(root, relative, expected, maxBytes)
	if err != nil {
		return nil, err
	}
	return scanContent(relative, data)
}

func scanContent(relative string, data []byte) ([]Finding, error) {
	reader := bufio.NewReaderSize(bytes.NewReader(data), 64*1024)
	findings := make([]Finding, 0)
	lineNumber := 0
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			lineNumber++
			for _, match := range secret.Detect(line) {
				findings = append(findings, newFinding(relative, lineNumber, match.Rule, match.Severity, "Potential secret value detected; matched content is redacted."))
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
