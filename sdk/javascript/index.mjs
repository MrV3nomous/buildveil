import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execute = promisify(execFile);

export class BuildveilError extends Error {
  constructor(message, { code = 2, stdout = '', stderr = '' } = {}) {
    super(message);
    this.name = 'BuildveilError';
    this.code = code;
    this.stdout = stdout;
    this.stderr = stderr;
  }
}

export async function runBuildveil(args, options = {}) {
  if (!Array.isArray(args) || args.some((argument) => typeof argument !== 'string')) {
    throw new TypeError('args must be an array of strings');
  }
  const binaryPath = options.binaryPath ?? process.env.BUILDVEIL_BIN ?? 'buildveil';
  const binaryArgs = options.binaryArgs ?? [];
  if (typeof binaryPath !== 'string' || binaryPath.length === 0 || !Array.isArray(binaryArgs) || binaryArgs.some((argument) => typeof argument !== 'string')) {
    throw new TypeError('binaryPath must be a non-empty string and binaryArgs must be an array of strings');
  }
  const timeout = options.timeout ?? 300_000;
  const maxBuffer = options.maxBuffer ?? 64 * 1024 * 1024;
  if (!Number.isSafeInteger(timeout) || timeout <= 0 || !Number.isSafeInteger(maxBuffer) || maxBuffer <= 0) {
    throw new TypeError('timeout and maxBuffer must be positive safe integers');
  }
  try {
    const result = await execute(binaryPath, [...binaryArgs, ...args], {
      cwd: options.cwd,
      env: options.env ?? process.env,
      timeout,
      maxBuffer,
      windowsHide: true,
      encoding: 'utf8'
    });
    return { code: 0, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    const code = typeof error.code === 'number' ? error.code : 2;
    const stdout = typeof error.stdout === 'string' ? error.stdout : '';
    const stderr = typeof error.stderr === 'string' ? error.stderr : '';
    if (code === 1 && options.acceptFindings !== false) {
      return { code, stdout, stderr };
    }
    if (code === 2 && options.acceptIncomplete === true && stdout.trim() !== '') {
      try {
        const report = JSON.parse(stdout);
        const incomplete = report?.summary?.incomplete === true
          || report?.combined?.summary?.incomplete === true
          || report?.incomplete === true;
        if (incomplete) return { code, stdout, stderr };
      } catch {
        // A non-JSON or malformed runtime failure must remain an error.
      }
    }
    throw new BuildveilError(stderr.trim() || error.message, { code, stdout, stderr });
  }
}

function appendOption(args, name, value) {
  if (value === undefined || value === null || value === false) return;
  if (value === true) {
    args.push(name);
    return;
  }
  args.push(name, String(value));
}

function appendSharedOptions(args, options) {
  appendOption(args, '--max-file-size', options.maxFileSize);
  appendOption(args, '--max-context-size', options.maxContextSize);
  appendOption(args, '--max-files', options.maxFiles);
  appendOption(args, '--top', options.top);
  appendOption(args, '--config', options.config);
  appendOption(args, '--baseline', options.baseline);
  appendOption(args, '--write-baseline', options.writeBaseline);
  appendOption(args, '--fail-on', options.failOn ?? 'none');
  if (Array.isArray(options.ignore)) {
    for (const rule of options.ignore) args.push('--ignore', String(rule));
  }
}

function parseJSON(result, label) {
  try {
    return JSON.parse(result.stdout);
  } catch (error) {
    throw new BuildveilError(`${label} returned invalid JSON: ${error.message}`, {
      code: 2,
      stdout: result.stdout,
      stderr: result.stderr
    });
  }
}

export async function scanContext(context = '.', options = {}) {
  const args = ['scan', context, '--format', 'json'];
  appendSharedOptions(args, options);
  if (options.trivy) args.push('--trivy');
  const result = await runBuildveil(args, { ...options, acceptIncomplete: true });
  return { ...parseJSON(result, 'Buildveil scan'), exitCode: result.code, stderr: result.stderr };
}

export async function explainPath(context, path, options = {}) {
  if (typeof path !== 'string' || path.length === 0) throw new TypeError('path is required');
  const result = await scanContext(context, options);
  const normalized = path.replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/$/, '');
  const entry = result.files?.find((file) => file.path.replace(/\/$/, '') === normalized);
  if (!entry) throw new BuildveilError(`Path not found in context inventory: ${path}`);
  return entry;
}

export async function compareIgnoreFile(context, proposedIgnoreFile, options = {}) {
  if (typeof proposedIgnoreFile !== 'string' || proposedIgnoreFile.length === 0) {
    throw new TypeError('proposedIgnoreFile is required');
  }
  const args = ['ignore', 'compare', context, '--ignore-file', proposedIgnoreFile, '--format', 'json'];
  appendOption(args, '--file', options.dockerfile);
  appendOption(args, '--max-file-size', options.maxFileSize);
  appendOption(args, '--fail-on', options.failOn ?? 'none');
  const result = await runBuildveil(args, { ...options, acceptIncomplete: true });
  return { ...parseJSON(result, 'Buildveil ignore comparison'), exitCode: result.code, stderr: result.stderr };
}

export async function scanCompose(project = '.', options = {}) {
  const args = ['compose', project, '--format', 'json'];
  if (!Array.isArray(options.files) || options.files.length === 0) {
    throw new TypeError('options.files must contain at least one Compose file');
  }
  for (const file of options.files) args.push('--file', String(file));
  appendSharedOptions(args, options);
  if (options.trivy) args.push('--trivy');
  const result = await runBuildveil(args, { ...options, acceptIncomplete: true });
  return { ...parseJSON(result, 'Buildveil Compose scan'), exitCode: result.code, stderr: result.stderr };
}

export async function scanImage(image, options = {}) {
  if (typeof image !== 'string' || image.length === 0) throw new TypeError('image is required');
  const args = ['image', 'scan', '--format', 'json', '--fail-on', options.failOn ?? 'none'];
  if (Array.isArray(options.tools)) {
    for (const tool of options.tools) args.push('--tool', String(tool));
  }
  args.push(image);
  const result = await runBuildveil(args, options);
  return { ...parseJSON(result, 'Buildveil image scan'), exitCode: result.code, stderr: result.stderr };
}

export async function generateSBOM(image, options = {}) {
  if (typeof image !== 'string' || image.length === 0) throw new TypeError('image is required');
  const args = ['sbom', '--format', options.format ?? 'cyclonedx-json'];
  appendOption(args, '--tool', options.tool);
  appendOption(args, '--output', options.output);
  args.push(image);
  const result = await runBuildveil(args, options);
  return { output: options.output, stdout: result.stdout, stderr: result.stderr };
}
