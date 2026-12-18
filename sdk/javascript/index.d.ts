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

export interface ContextFile {
  path: string;
  type: string;
  included: boolean;
  metadata?: boolean;
  size: number;
  matching_rules?: Array<{ line: number; pattern: string; ignored: boolean }>;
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

export interface ScanReport {
  schema_version: string;
  root: string;
  dockerfile: string;
  ignore_file: string;
  summary: Record<string, unknown>;
  files: ContextFile[];
  copy_checks: Array<Record<string, unknown>>;
  findings: Finding[];
  dockerfile_diagnostics: Array<Record<string, unknown>>;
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
export function compareIgnoreFile(context: string, proposedIgnoreFile: string, options?: ScanOptions): Promise<Record<string, unknown>>;
export function scanCompose(project?: string, options?: ScanOptions & { files: string[] }): Promise<Record<string, unknown>>;
export function scanImage(image: string, options?: RunOptions & { tools?: string[]; failOn?: Severity }): Promise<Record<string, unknown>>;
export function generateSBOM(image: string, options?: RunOptions & { tool?: 'syft' | 'trivy' | 'docker-scout'; format?: 'cyclonedx-json' | 'spdx-json'; output?: string }): Promise<{ output?: string; stdout: string; stderr: string }>;
