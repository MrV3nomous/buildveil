export type Severity = 'none' | 'info' | 'low' | 'medium' | 'high' | 'critical';
export type BuildveilFormat = 'text' | 'json' | 'sarif' | 'markdown' | 'html' | 'github';

export interface RunOptions {
  binaryPath?: string;
  binaryArgs?: string[];
  cwd?: string;
  env?: Record<string, string | undefined>;
  timeout?: number;
  maxBuffer?: number;
  acceptFindings?: boolean;
  acceptIncomplete?: boolean;
}

export interface ScanOptions extends RunOptions {
  maxFileSize?: number;
  maxContextSize?: number;
  maxFiles?: number;
  top?: number;
  config?: string;
  baseline?: string;
  writeBaseline?: string;
  failOn?: Severity;
  ignore?: string[];
  trivy?: boolean;
}

export interface IgnoreCompareOptions extends RunOptions {
  dockerfile?: string;
  maxFileSize?: number;
  failOn?: Severity;
}

export interface IgnoreDecision {
  line: number;
  pattern: string;
  ignored: boolean;
}

export interface LargestEntry {
  path: string;
  files?: number;
  bytes: number;
}

export interface ScanSummary {
  included_files: number;
  excluded_files: number;
  included_bytes: number;
  excluded_bytes: number;
  files_inspected: number;
  files_skipped: number;
  ignored_directories: number;
  incomplete: boolean;
  largest_files: LargestEntry[];
  largest_directories: LargestEntry[];
  context_limit_exceeded: boolean;
}

export interface ContextFile {
  path: string;
  type: string;
  included: boolean;
  metadata?: boolean;
  size: number;
  decision?: IgnoreDecision;
  matching_rules?: IgnoreDecision[];
  inspected: boolean;
  inspection_note?: string;
}

export interface Finding {
  path: string;
  line?: number;
  rule: string;
  severity: string;
  message?: string;
  fingerprint: string;
  suppressed?: boolean;
}

export interface CopyCheck {
  line: number;
  instruction: string;
  source: string;
  status: string;
  reason?: string;
}

export interface ScanReport {
  schema_version: string;
  root: string;
  dockerfile: string;
  ignore_file: string;
  summary: ScanSummary;
  files: ContextFile[];
  copy_checks: CopyCheck[];
  findings: Finding[];
  dockerfile_diagnostics: Array<Record<string, unknown>>;
  exitCode: number;
  stderr: string;
}

export interface IgnorePathChange {
  path: string;
  size: number;
}

export interface IgnoreComparison {
  schema_version: string;
  incomplete: boolean;
  current: ScanSummary;
  proposed: ScanSummary;
  newly_included: IgnorePathChange[];
  newly_excluded: IgnorePathChange[];
  new_findings: Finding[];
  resolved_findings: Finding[];
  newly_broken_copy_sources: CopyCheck[];
  resolved_copy_sources: CopyCheck[];
  exitCode: number;
  stderr: string;
}

export class BuildveilError extends Error {
  code: number;
  stdout: string;
  stderr: string;
}

export function runBuildveil(args: string[], options?: RunOptions): Promise<{ code: number; stdout: string; stderr: string }>;
export function scanContext(context?: string, options?: ScanOptions): Promise<ScanReport>;
export function explainPath(context: string, path: string, options?: ScanOptions): Promise<ContextFile>;
export function compareIgnoreFile(context: string, proposedIgnoreFile: string, options?: IgnoreCompareOptions): Promise<IgnoreComparison>;
export function scanCompose(project?: string, options?: ScanOptions & { files: string[] }): Promise<Record<string, unknown>>;
export function scanImage(image: string, options?: RunOptions & { tools?: string[]; failOn?: Severity }): Promise<Record<string, unknown>>;
export function generateSBOM(image: string, options?: RunOptions & { tool?: 'syft' | 'trivy' | 'docker-scout'; format?: 'cyclonedx-json' | 'spdx-json'; output?: string }): Promise<{ output?: string; stdout: string; stderr: string }>;
