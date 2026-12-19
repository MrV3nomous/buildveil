const assert = require('node:assert/strict');
const Module = require('node:module');
const test = require('node:test');
const vm = require('node:vm');

const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === 'vscode') return {};
  return originalLoad.call(this, request, parent, isMain);
};

let renderExplorer;
let renderIgnorePreview;

try {
  ({ renderExplorer, renderIgnorePreview } = require('../extension.js'));
} finally {
  Module._load = originalLoad;
}

function createDocument() {
  const elements = new Map();

  function createElement(tag) {
    const classes = new Set();
    const listeners = new Map();
    let textContent = '';

    return {
      tag,
      children: [],
      dataset: {},
      listeners,
      className: '',
      get textContent() { return textContent; },
      set textContent(value) { textContent = value == null ? '' : String(value); },
      value: '',
      innerHTML: '',
      classList: {
        toggle(name, force) {
          const enabled = typeof force === 'boolean' ? force : !classes.has(name);
          if (enabled) classes.add(name);
          else classes.delete(name);
          return enabled;
        },
        contains(name) {
          return classes.has(name);
        }
      },
      append(...items) {
        this.children.push(...items);
      },
      appendChild(item) {
        this.children.push(item);
        return item;
      },
      replaceChildren(...items) {
        this.children = [];
        this.children.push(...items);
      },
      addEventListener(name, callback) {
        listeners.set(name, callback);
      }
    };
  }

  return {
    elements,
    getElementById(id) {
      if (!elements.has(id)) {
        const element = createElement('element');
        if (id === 'state') element.value = 'all';
        elements.set(id, element);
      }
      return elements.get(id);
    },
    createElement,
    querySelectorAll(selector) {
      if (selector === '#fileRows tr') {
        return this.getElementById('fileRows').children;
      }
      return [];
    }
  };
}

function runWebviewScript(html, document) {
  const match = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
  assert.ok(match, 'webview must contain its nonce-protected rendering script');

  vm.runInNewContext(match[1], {
    document,
    acquireVsCodeApi: () => ({ postMessage() {} })
  });

  return document;
}

function makeExplorerResult(incomplete = false) {
  return {
    summary: {
      included_files: 1,
      excluded_files: 1,
      included_bytes: 12,
      excluded_bytes: 7,
      files_inspected: 1,
      files_skipped: 0,
      incomplete
    },
    ignore_file: '.dockerignore',
    findings: [
      {
        severity: 'high',
        rule: 'secret-test',
        path: 'private.txt',
        message: 'Potential sensitive content.'
      }
    ],
    files: [
      {
        path: 'hello.txt',
        type: 'file',
        included: true,
        size: 12,
        decision: { line: 1, pattern: '*.txt', ignored: false }
      },
      {
        path: 'ignored.tmp',
        type: 'file',
        included: false,
        size: 7,
        decision: { line: 2, pattern: '*.tmp', ignored: true }
      }
    ],
    copy_checks: [
      {
        line: 3,
        instruction: 'COPY',
        source: 'hello.txt',
        status: 'OK',
        reason: 'Source exists in the build context.'
      }
    ]
  };
}

function makeIgnoreComparison(incomplete = false) {
  return {
    incomplete,
    current: { included_files: 2, included_bytes: 20 },
    proposed: { included_files: 3, included_bytes: 30 },
    newly_included: [{ path: 'ignored.tmp', size: 10 }],
    newly_excluded: [{ path: 'private.pem', size: 20 }],
    new_findings: [
      { severity: 'high', rule: 'secret', path: 'private.pem', message: 'Sensitive path' }
    ],
    newly_broken_copy_sources: [
      { line: 7, instruction: 'COPY', source: 'private.pem', status: 'EXCLUDED' }
    ]
  };
}

test('Context Explorer renders summary, findings, inventory decisions and COPY checks', () => {
  const document = createDocument();
  const html = renderExplorer({
    context: 'fixture',
    result: makeExplorerResult()
  });

  runWebviewScript(html, document);

  assert.equal(document.getElementById('included').textContent, '1');
  assert.equal(document.getElementById('excluded').textContent, '1');
  assert.equal(document.getElementById('includedBytes').textContent, '12 B');
  assert.equal(document.getElementById('excludedBytes').textContent, '7 B');

  const findings = document.getElementById('findingRows').children;
  assert.equal(findings.length, 1);
  assert.equal(findings[0].children[0].textContent, 'high');
  assert.equal(findings[0].children[1].textContent, 'secret-test');

  const files = document.getElementById('fileRows').children;
  assert.equal(files.length, 2);
  assert.equal(files[0].children[1].children[0].textContent, 'hello.txt');
  assert.equal(files[0].children[4].textContent, 'line 1: *.txt');
  assert.equal(files[1].children[1].children[0].textContent, 'ignored.tmp');
  assert.equal(files[1].children[4].textContent, 'line 2: *.tmp');

  const copyChecks = document.getElementById('copyRows').children;
  assert.equal(copyChecks.length, 1);
  assert.ok(copyChecks[0].children[0].textContent.includes('COPY'));
  assert.ok(copyChecks[0].children[0].textContent.includes('3'));
  assert.equal(copyChecks[0].children[2].textContent, 'OK');
});

test('Context Explorer filters inventory by path and inclusion state', () => {
  const document = createDocument();
  runWebviewScript(renderExplorer({
    context: 'fixture',
    result: makeExplorerResult()
  }), document);

  const files = document.getElementById('fileRows').children;
  const search = document.getElementById('search');
  const state = document.getElementById('state');

  search.value = 'ignored';
  search.listeners.get('input')();

  assert.equal(files[0].classList.contains('hidden'), true);
  assert.equal(files[1].classList.contains('hidden'), false);

  search.value = '';
  search.listeners.get('input')();
  state.value = 'included';
  state.listeners.get('change')();

  assert.equal(files[0].classList.contains('hidden'), false);
  assert.equal(files[1].classList.contains('hidden'), true);
});

test('Context Explorer displays the incomplete-scan warning', () => {
  const document = createDocument();
  runWebviewScript(renderExplorer({
    context: 'fixture',
    result: makeExplorerResult(true)
  }), document);

  assert.equal(document.getElementById('incomplete').classList.contains('hidden'), false);
});

test('ignore preview renders every comparison table row', () => {
  const document = createDocument();
  const html = renderIgnorePreview(makeIgnoreComparison());

  runWebviewScript(html, document);

  for (const id of ['included', 'excluded', 'findings', 'copy']) {
    assert.equal(document.getElementById(id).children.length, 1, `expected one rendered row in ${id}`);
  }

  assert.equal(
    document.getElementById('included').children[0].children[0].textContent,
    'ignored.tmp'
  );
  assert.equal(
    document.getElementById('copy').children[0].children[2].textContent,
    'private.pem'
  );
});

test('ignore preview visibly warns when the comparison is incomplete', () => {
  const html = renderIgnorePreview(makeIgnoreComparison(true));

  assert.match(html, /class="warn"/);
  assert.match(html, /comparison may be partial/);
});
