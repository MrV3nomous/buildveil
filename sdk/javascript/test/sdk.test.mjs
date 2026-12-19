import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { compareIgnoreFile, explainPath, scanContext, scanImage, scanCompose, runBuildveil, BuildveilError } from '../index.mjs';

function fakeOptions(source) {
  return {
    binaryPath: process.execPath,
    binaryArgs: ['-e', source],
    acceptFindings: true
  };
}

describe('Buildveil JavaScript SDK', () => {
  it('returns a parsed scan report and preserves findings exit code', async () => {
    const report = { files: [{ path: 'src/main.go', included: true }], findings: [] };
    const options = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(report))}); process.exitCode=1`);
    const result = await scanContext('.', options);
    assert.equal(result.files[0].path, 'src/main.go');
    assert.equal(result.exitCode, 1);
  });

  it('returns incomplete scan reports with exit code 2', async () => {
    const report = { summary: { incomplete: true }, files: [], findings: [] };
    const options = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(report))}); process.exitCode=2`);
    const result = await scanContext('.', options);
    assert.equal(result.exitCode, 2);
    assert.equal(result.summary.incomplete, true);
  });

  it('does not accept exit code 2 without an incomplete report', async () => {
    const report = { summary: { incomplete: false }, files: [], findings: [] };
    const options = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(report))}); process.exitCode=2`);
    await assert.rejects(() => scanContext('.', options), BuildveilError);
  });

  it('returns incomplete comparison and Compose reports with exit code 2', async () => {
    const comparison = { incomplete: true, current: {}, proposed: {} };
    const comparisonOptions = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(comparison))}); process.exitCode=2`);
    const comparisonResult = await compareIgnoreFile('.', 'proposed.dockerignore', comparisonOptions);
    assert.equal(comparisonResult.exitCode, 2);
    assert.equal(comparisonResult.incomplete, true);

    const compose = { combined: { summary: { incomplete: true } }, services: [] };
    const composeOptions = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(compose))}); process.exitCode=2`);
    const composeResult = await scanCompose('.', { ...composeOptions, files: ['compose.yaml'] });
    assert.equal(composeResult.exitCode, 2);
    assert.equal(composeResult.combined.summary.incomplete, true);
  });

  it('explains a path from the inventory', async () => {
    const report = { files: [{ path: 'src/main.go', included: false, matching_rules: [] }] };
    const options = fakeOptions(`process.stdout.write(${JSON.stringify(JSON.stringify(report))})`);
    const result = await explainPath('.', 'src/main.go', options);
    assert.equal(result.included, false);
  });

  it('builds compare, Compose and image commands with JSON output', async () => {
    const source = `process.stdout.write(JSON.stringify({args:process.argv.slice(1)}))`;
    const options = fakeOptions(source);
    const comparison = await compareIgnoreFile('.', '../proposed.dockerignore', {
      ...options,
      dockerfile: 'Dockerfile.ci',
      maxFileSize: 2048,
      failOn: 'high'
    });
    assert.ok(comparison.args.includes('ignore'));
    assert.ok(comparison.args.includes('--file'));
    assert.ok(comparison.args.includes('Dockerfile.ci'));
    assert.ok(comparison.args.includes('--max-file-size'));
    assert.ok(comparison.args.includes('2048'));
    assert.ok(comparison.args.includes('--fail-on'));
    assert.ok(comparison.args.includes('high'));
    assert.ok(comparison.args.includes('ignore'));
    const compose = await scanCompose('.', { ...options, files: ['compose.yaml', 'compose.prod.yaml'] });
    assert.ok(compose.args.includes('compose'));
    assert.equal(compose.args.filter((item) => item === '--file').length, 2);
    const image = await scanImage('example/app:latest', options);
    assert.ok(image.args.includes('image'));
  });

  it('rejects invalid inputs and non-finding execution errors', async () => {
    await assert.rejects(() => scanCompose('.', fakeOptions('')), TypeError);
    await assert.rejects(() => runBuildveil(['version'], { binaryArgs: ['ok', 7] }), TypeError);
    await assert.rejects(() => runBuildveil(['version'], { timeout: 0 }), TypeError);
    const options = fakeOptions(`process.stderr.write('failure'); process.exitCode=2`);
    await assert.rejects(() => scanContext('.', options), BuildveilError);
  });
});
